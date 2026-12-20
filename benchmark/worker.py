import asyncio
import json
import math
import ssl
import sys
from contextlib import asynccontextmanager
from datetime import timedelta
from importlib import import_module
from pathlib import Path
from time import perf_counter, process_time
from urllib.parse import urlsplit

from realtime import run_sse, run_websocket
from workloads import CLIENTS, HEADERS, TIMEOUT, WORKLOADS


@asynccontextmanager
async def open_client(name, module, workload, origin, ca):
    url = origin + workload.path
    connections = workload.connections
    h2 = workload.listener == "h2"
    h3 = workload.listener == "h3"
    versions = {"h1": "1.1", "tls": "1.1", "h2": "2", "h3": "3"}
    details = {}

    if name.startswith("redc-"):
        client = module.Client(
            backend=name.removeprefix("redc-"),
            cert=str(ca),
            no_proxy="*",
            http_version=versions[workload.listener],
            headers=HEADERS,
            max_host_connections=connections,
            max_total_connections=connections,
            max_idle_connections=connections,
            max_concurrent_streams=workload.workers,
            timeout=(TIMEOUT, TIMEOUT),
        )
        details["version"] = module.__version__
        details["curl"] = client.curl_version.strip()

    elif name == "aiohttp":
        async with module.ClientSession(
            headers=HEADERS,
            trust_env=False,
            connector=module.TCPConnector(
                limit=connections, ssl=ssl.create_default_context(cafile=ca)
            ),
            timeout=module.ClientTimeout(total=TIMEOUT),
        ) as client:

            async def get():
                async with client.get(url, allow_redirects=False) as response:
                    return response.status, await response.read(), response.headers.get

            yield get, details
        return

    elif name == "httpx":
        client = module.AsyncClient(
            http2=h2,
            timeout=TIMEOUT,
            verify=ssl.create_default_context(cafile=ca),
            trust_env=False,
            limits=module.Limits(
                max_connections=connections, max_keepalive_connections=connections
            ),
            headers=HEADERS,
            follow_redirects=False,
        )

    elif name == "curl_cffi":
        version = module.CurlHttpVersion
        multi = module.AsyncCurl()
        multi.setopt(module.CurlMOpt.MAX_HOST_CONNECTIONS, connections)
        multi.setopt(module.CurlMOpt.MAX_TOTAL_CONNECTIONS, connections)
        multi.setopt(module.CurlMOpt.MAXCONNECTS, connections)
        multi.setopt(module.CurlMOpt.MAX_CONCURRENT_STREAMS, workload.workers)
        details["curl"] = module.__curl_version__
        client = module.requests.AsyncSession(
            async_curl=multi,
            max_clients=workload.workers,
            http_version=version.V3ONLY if h3 else version.V2_0 if h2 else version.V1_1,
            trust_env=False,
            verify=str(ca),
            headers=HEADERS,
            timeout=TIMEOUT,
            allow_redirects=False,
        )

    elif name == "niquests":
        address = urlsplit(origin)
        endpoint = (address.hostname, address.port)
        client = module.AsyncSession(
            verify=str(ca),
            headers=HEADERS,
            timeout=TIMEOUT,
            disable_http1=h2 or h3,
            disable_http2=not h2,
            disable_http3=not h3,
            quic_cache_layer={endpoint: endpoint} if h3 else None,
            pool_maxsize=connections,
            multiplexed=h2 or h3,
        )
        client.trust_env = False

    elif name == "nextreq":
        client = module.AsyncClient(
            headers=HEADERS,
            verify=str(ca),
            trust_env=False,
            timeout=TIMEOUT,
            follow_redirects=False,
            http1=not h2,
            http2=h2,
            max_connections=connections,
            max_keepalive_connections=connections,
        )

    elif name == "primp":
        client = module.AsyncClient(
            headers=HEADERS,
            ca_cert_file=str(ca),
            timeout=TIMEOUT,
            cookie_store=False,
            http2_only=h2,
            follow_redirects=False,
        )

        async def get():
            response = await client.get(url)
            return response.status_code, response.content, response.headers.get

        yield get, details
        return

    elif name == "pyreqwest":
        builder = (
            module.ClientBuilder()
            .default_headers(HEADERS)
            .add_root_certificate_pem(ca.read_bytes())
            .no_proxy()
            .timeout(timedelta(seconds=TIMEOUT))
            .pool_max_idle_per_host(connections)
        )
        if h2:
            builder.http2(True)
        else:
            builder.http1_only()

        async with builder.build() as client:

            async def get():
                response = await client.get(url).build().send()
                return response.status, await response.bytes(), response.get_header

            yield get, details
        return

    else:  # rnet
        client = module.Client(
            default_headers=HEADERS,
            cookie_store=False,
            no_proxy=True,
            verify=ca,
            http1_only=not h2,
            http2_only=h2,
            timeout=TIMEOUT,
            pool_max_idle_per_host=connections,
        )

        async def get():
            response = await client.get(url)
            return response.status, await response.bytes(), response.headers.get

        yield get, details
        return

    async with client:

        async def get():
            response = await client.get(url)
            if name == "niquests" and response.lazy:
                await client.gather(response)
            return response.status_code, response.content, response.headers.get

        yield get, details


def check_response(workload, status, body, header):
    protocol = header("x-bench-protocol")
    connection = header("x-bench-connection")
    if isinstance(protocol, bytes):
        protocol = protocol.decode("ascii")

    if status != 200 or protocol != workload.protocol or not connection:
        raise RuntimeError(
            f"expected 200 and {workload.protocol}, got {status}, {protocol}, {connection}"
        )
    if body != workload.body:
        raise RuntimeError(
            f"unexpected response body ({len(body)} bytes, expected {len(workload.body)})"
        )
    return connection


async def run(name, module, workload, origin, ca, warmup, duration):
    async with open_client(name, module, workload, origin, ca) as (get, details):
        check_response(workload, *(await get()))

        async def warm(stop):
            while perf_counter() < stop:
                check_response(workload, *(await get()))

        stop = perf_counter() + warmup
        await asyncio.gather(*(warm(stop) for _ in range(workload.workers)))

        observed_connections = set()

        async def sample(stop):
            latencies = []
            while (begin := perf_counter()) < stop:
                response = await get()
                latencies.append(perf_counter() - begin)
                observed_connections.add(check_response(workload, *response))

            return latencies

        cpu_start = process_time()
        start = perf_counter()
        batch = await asyncio.gather(
            *(sample(start + duration) for _ in range(workload.workers))
        )
        elapsed = perf_counter() - start
        cpu = process_time() - cpu_start

    if workload.listener in ("h2", "h3") and len(observed_connections) != 1:
        raise RuntimeError(
            f"expected one reused connection, observed {len(observed_connections)}"
        )

    latencies = sorted(sample for group in batch for sample in group)
    count = len(latencies)
    if not count:
        raise RuntimeError("measurement elapsed before a request completed")

    return {
        "requests": count,
        "elapsed_s": elapsed,
        "req_s": count / elapsed,
        "mib_s": (len(workload.body) * count / (1 << 20)) / elapsed,
        "cpu_us": cpu * 1e6 / count,
        "p99_ms": 1000 * latencies[math.ceil(count * 0.99) - 1],
        "observed_connections": len(observed_connections),
        "client_details": details,
    }


if __name__ == "__main__":
    name, scenario, origin, ca, warmup, duration, loop = sys.argv[1:]
    client = CLIENTS[name]
    module = import_module(client.module)
    workload = WORKLOADS[scenario]
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    if loop == "uvloop":
        loop_factory = import_module("uvloop").new_event_loop

    if workload.listener == "websocket":
        sample = run_websocket(
            name, module, workload, origin, float(warmup), float(duration)
        )
    elif workload.listener == "sse":
        transport = import_module(client.transport) if client.transport else None
        sample = run_sse(
            name, module, transport, workload, origin, float(warmup), float(duration)
        )
    else:
        sample = run(
            name, module, workload, origin, Path(ca), float(warmup), float(duration)
        )

    result = asyncio.run(sample, loop_factory=loop_factory)
    print(json.dumps(result, allow_nan=False))
