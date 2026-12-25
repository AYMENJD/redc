import asyncio
import inspect
import sys
import weakref

import pytest

import redc.client
from redc import Client, StreamCallback


async def test_proactor_loop_requires_threaded_backend(monkeypatch, server_url):
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(redc.client, "_PROACTOR_EVENT_LOOP", type(loop))

    with pytest.raises(RuntimeError, match=r'Use Client\(backend="threaded"\)'):
        Client()

    async with Client(backend="threaded", base_url=server_url) as client:
        response = await client.get("/get")
        assert response.status_code == 200


async def test_manual_close(server_url):
    client = Client(base_url=server_url)
    r = await client.get("/get")
    assert r.status_code == 200
    await client.close()

    with pytest.raises(RuntimeError):
        await client.get("/get")


@pytest.mark.parametrize(
    "drop_client", [False, True], ids=["reuse-client", "drop-client"]
)
async def test_cancellation_releases_connection(backend, drop_client):
    request_started = asyncio.Event()
    disconnected = asyncio.Event()

    async def serve(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            if request.startswith(b"GET /slow "):
                request_started.set()
                await reader.read()
                disconnected.set()
            else:
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def retain_client(client):
        def on_chunk(data, size):
            assert client.is_running

        return StreamCallback(on_chunk)

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        client = Client(
            base_url=f"http://127.0.0.1:{port}",
            backend="threaded" if backend == "threaded" else "asyncio",
            max_host_connections=1,
        )
        client_ref = weakref.ref(client)
        task = asyncio.create_task(
            client.get("/slow", stream_callback=retain_client(client))
        )
        try:
            await asyncio.wait_for(request_started.wait(), 3)
            if drop_client:
                client = None
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            # A cancelled task can still retain the client through its traceback.
            task = None

            # The server never replies to /slow. The cancelled transfer must
            # release its socket and free the connection slot.
            await asyncio.wait_for(disconnected.wait(), 3)
            if client is not None:
                response = await asyncio.wait_for(client.get("/fast"), 3)
                assert response.content == b"ok"
            else:

                async def wait_for_collection():
                    while client_ref() is not None:
                        await asyncio.sleep(0.01)

                await asyncio.wait_for(wait_for_collection(), 3)
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

            remaining_client = client_ref()
            if remaining_client is not None:
                await remaining_client.close()


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"base_url": 1}, TypeError),
        ({"http_version": 2}, TypeError),
        ({"http_version": "4"}, ValueError),
        ({"read_buffer_size": 1}, ValueError),
        ({"max_host_connections": -1}, ValueError),
        ({"pool_max_size": 0}, ValueError),
        ({"pool_min_size": 5, "pool_max_size": 4}, ValueError),
        ({"backend": "nope"}, ValueError),
        ({"verbose": "yes"}, TypeError),
    ],
)
async def test_invalid_options_raise(options, error):
    with pytest.raises(error):
        Client(**options)


async def test_invalid_request_options_raise(client_with_no_base):
    for name in ("interface", "unix_socket", "no_proxy", "tls_groups"):
        with pytest.raises(TypeError, match=name):
            await client_with_no_base.get("http://127.0.0.1", **{name: 1})

    with pytest.raises(ValueError, match="http_version"):
        await client_with_no_base.get("http://127.0.0.1", http_version="9")


@pytest.mark.skipif(sys.version_info < (3, 12), reason="needs markcoroutinefunction")
@pytest.mark.parametrize(
    "method", ["get", "head", "post", "put", "patch", "delete", "options", "request"]
)
def test_methods_are_coroutine_functions(method):
    assert inspect.iscoroutinefunction(getattr(Client, method))
