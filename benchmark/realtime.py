import asyncio
import math
from contextlib import AsyncExitStack, asynccontextmanager
from time import perf_counter, process_time, time_ns
from urllib.parse import urlencode

from workloads import HEADERS, TIMEOUT


SSE_INTERVAL = 0.02


async def run_parallel(coroutines):
    async with asyncio.TaskGroup() as group:
        tasks = [group.create_task(coroutine) for coroutine in coroutines]

    return [task.result() for task in tasks]


def measure(batch, start, cpu_start):
    elapsed = perf_counter() - start
    cpu = process_time() - cpu_start
    latencies = sorted(latency for group in batch for latency in group)
    count = len(latencies)
    if not count:
        raise RuntimeError("measurement elapsed before any messages arrived")

    return {
        "elapsed_s": elapsed,
        "cpu_us": cpu * 1e6 / count,
        "p99_ms": 1000 * latencies[math.ceil(count * 0.99) - 1],
    }, count


def redc_client(name, module, connections):
    return module.Client(
        backend=name.removeprefix("redc-"),
        no_proxy="*",
        http_version="1.1",
        headers=HEADERS,
        max_host_connections=connections,
        max_total_connections=connections,
        timeout=(TIMEOUT, TIMEOUT),
    )


def niquests_client(module, connections):
    client = module.AsyncSession(
        headers=HEADERS,
        timeout=TIMEOUT,
        disable_http2=True,
        disable_http3=True,
        pool_maxsize=connections,
    )
    client.trust_env = False
    return client


@asynccontextmanager
async def open_websocket(name, module, workload, url):
    async with AsyncExitStack() as stack:
        limit = workload.connections
        if name == "redc-asyncio":
            client = await stack.enter_async_context(redc_client(name, module, limit))

            @asynccontextmanager
            async def connect():
                async with client.websocket(url) as socket:
                    yield socket.send, socket.recv

        elif name == "websockets":

            @asynccontextmanager
            async def connect():
                async with module.connect(
                    url,
                    compression=None,
                    proxy=None,
                    ping_interval=None,
                    open_timeout=TIMEOUT,
                ) as socket:
                    yield socket.send, socket.recv

        elif name == "aiohttp":
            client = await stack.enter_async_context(
                module.ClientSession(headers=HEADERS, trust_env=False)
            )

            @asynccontextmanager
            async def connect():
                async with client.ws_connect(url, compress=0) as socket:
                    yield socket.send_bytes, socket.receive_bytes

        elif name == "curl_cffi":
            client = await stack.enter_async_context(
                module.requests.AsyncSession(
                    headers=HEADERS, max_clients=limit, trust_env=False, timeout=TIMEOUT
                )
            )

            @asynccontextmanager
            async def connect():
                async with client.ws_connect(url, allow_redirects=False) as socket:

                    async def recv():
                        data, flags = await socket.recv()
                        if not flags & module.CurlWsFlag.BINARY:
                            raise RuntimeError(
                                f"expected a binary WebSocket message, got {flags}"
                            )
                        return data

                    yield socket.send_bytes, recv

        elif name == "rnet":
            client = module.Client(default_headers=HEADERS, no_proxy=True)

            @asynccontextmanager
            async def connect():
                socket = await client.websocket(url)
                try:

                    async def send(data):
                        await socket.send(module.Message.from_binary(data))

                    async def recv():
                        message = await socket.recv()
                        return message.binary if message is not None else None

                    yield send, recv
                finally:
                    await socket.close()

        else:  # Niquests
            client = await stack.enter_async_context(niquests_client(module, limit))

            @asynccontextmanager
            async def connect():
                response = await client.get(url, allow_redirects=False)
                if response.status_code != 101 or response.extension is None:
                    raise RuntimeError(
                        f"WebSocket upgrade returned {response.status_code}"
                    )
                try:
                    yield (
                        response.extension.send_payload,
                        response.extension.next_payload,
                    )
                finally:
                    await response.extension.close()

        sockets = await run_parallel(
            stack.enter_async_context(connect()) for _ in range(limit)
        )
        yield sockets


async def run_websocket(name, module, workload, origin, warmup, duration):
    async with open_websocket(
        name, module, workload, origin + workload.path
    ) as sockets:

        async def echo(send, recv, stop, measure_latency):
            latencies = []
            while (sent := perf_counter()) < stop:
                await send(workload.body)
                data = await recv()
                received = perf_counter()
                if data != workload.body:
                    raise RuntimeError("unexpected WebSocket echo")
                if measure_latency:
                    latencies.append(received - sent)

            return latencies

        stop = perf_counter() + warmup
        await run_parallel(echo(*socket, stop, False) for socket in sockets)

        cpu_start = process_time()
        start = perf_counter()
        batch = await run_parallel(
            echo(*socket, start + duration, True) for socket in sockets
        )
        stats, count = measure(batch, start, cpu_start)

    return {
        **stats,
        "messages": count,
        "messages_s": count / stats["elapsed_s"],
        "connections": len(sockets),
        "payload_bytes": len(workload.body),
    }


@asynccontextmanager
async def open_sse(name, module, transport, workload, url):
    async with AsyncExitStack() as stack:
        limit = workload.connections
        if name.startswith("redc-"):
            client = await stack.enter_async_context(redc_client(name, module, limit))

            @asynccontextmanager
            async def connect():
                async with client.sse(url) as events:
                    yield events.__anext__, "id"

        elif name == "httpx-sse":
            client = await stack.enter_async_context(
                transport.AsyncClient(
                    headers=HEADERS,
                    trust_env=False,
                    timeout=TIMEOUT,
                    limits=transport.Limits(max_connections=limit),
                )
            )

            @asynccontextmanager
            async def connect():
                async with module.aconnect_sse(client, "GET", url) as source:
                    source.response.raise_for_status()
                    yield source.aiter_sse().__anext__, "id"

        elif name == "aiohttp-sse-client":
            client = await stack.enter_async_context(
                transport.ClientSession(
                    headers=HEADERS,
                    trust_env=False,
                    timeout=transport.ClientTimeout(total=None, sock_read=TIMEOUT),
                )
            )

            @asynccontextmanager
            async def connect():
                async with module.EventSource(
                    url, session=client, max_connect_retry=0
                ) as source:
                    yield source.__anext__, "last_event_id"

        else:  # Niquests
            client = await stack.enter_async_context(niquests_client(module, limit))

            @asynccontextmanager
            async def connect():
                extension_url = url.replace("http://", "psse://", 1)
                response = await client.get(extension_url, allow_redirects=False)
                response.raise_for_status()
                if response.extension is None:
                    raise RuntimeError("Niquests did not open an SSE stream")
                try:
                    yield response.extension.next_payload, "id"
                finally:
                    await response.extension.close()

        streams = await run_parallel(
            stack.enter_async_context(connect()) for _ in range(limit)
        )
        yield streams


async def run_sse(name, module, transport, workload, origin, warmup, duration):
    warm_count = math.ceil(warmup / SSE_INTERVAL)
    sample_count = math.ceil(duration / SSE_INTERVAL)
    last_id = warm_count + sample_count
    payload = workload.body.decode("ascii")

    async def read_events(receive, id_attribute, first, last, measure_latency):
        latencies = []
        for expected in range(first, last + 1):
            try:
                event = await receive()
            except StopAsyncIteration:
                event = None

            received = time_ns()
            if event is None:
                raise RuntimeError(f"SSE stream ended before event {expected}/{last}")
            event_id = int(getattr(event, id_attribute))
            if event_id != expected:
                raise RuntimeError(
                    f"expected SSE event {expected}, received {event_id}"
                )
            sent, _, data = event.data.partition("\n")
            latency = received - int(sent)
            if data != payload or latency < 0:
                raise RuntimeError("unexpected SSE payload or timestamp")
            if measure_latency:
                latencies.append(latency / 1e9)

        return latencies

    # A shared start keeps the server's event schedule independent of the client.
    query = urlencode({"start": time_ns() + 1_000_000_000, "count": last_id})
    async with open_sse(
        name, module, transport, workload, f"{origin}{workload.path}?{query}"
    ) as streams:
        await run_parallel(
            read_events(*stream, 1, warm_count, False) for stream in streams
        )

        cpu_start = process_time()
        start = perf_counter()
        batch = await run_parallel(
            read_events(*stream, warm_count + 1, last_id, True) for stream in streams
        )
        stats, count = measure(batch, start, cpu_start)

    return {
        **stats,
        "events": count,
        "expected_events": sample_count * len(streams),
        "events_per_stream_s": 1 / SSE_INTERVAL,
        "connections": len(streams),
        "payload_bytes": len(workload.body),
    }
