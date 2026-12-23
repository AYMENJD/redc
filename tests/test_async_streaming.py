import asyncio

import pytest

from redc import Client
from redc.exceptions import HTTPError, OperationTimedoutError, PartialFileError


@pytest.mark.parametrize("finish_early", [False, True])
async def test_async_stream_headers_backpressure_and_trailers(backend, finish_early):
    release_body = asyncio.Event()
    body = bytes(range(256)) * 2048

    async def handle(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n"
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
                b"3\r\none\r\n"
            )
            await writer.drain()
            await release_body.wait()
            writer.write(
                f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\nX-End: done\r\n\r\n"
            )
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="1.1",
        ) as client:
            async with client.stream(
                "GET",
                f"http://127.0.0.1:{port}/",
                max_buffer_bytes=4096,
                timeout=(None, 1),
            ) as response:
                assert response.status_code == 200
                assert "link" not in response.headers
                assert response.trailers is None
                iterator = response.iter_bytes()
                first = await iterator.__anext__()
                assert first == b"one"
                release_body.set()

                if not finish_early:
                    await asyncio.sleep(0.02)
                    assert b"".join([piece async for piece in iterator]) == body
                    assert response.trailers == {"x-end": "done"}
                    assert response.completed_response is not None
                    assert response.completed_response.new_connections == 1
                    assert response.completed_response.connection_id >= 0
                    assert response.completed_response.queue_time_us >= 0

            release_body.set()


async def test_stream_timeout_covers_the_body(backend):
    async def handle(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfirst")
            await writer.drain()
            await asyncio.wait_for(reader.read(), 3)
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="1.1",
        ) as client:
            async with client.stream(
                "GET", f"http://127.0.0.1:{port}/", timeout=0.5
            ) as response:
                chunks = response.iter_bytes()
                assert await anext(chunks) == b"first"

                with pytest.raises(OperationTimedoutError):
                    await asyncio.wait_for(anext(chunks), 2)


async def test_stream_errors_during_iteration(backend):
    async def handle(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 8\r\n\r\nshort")
            await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="1.1",
        ) as client:
            async with client.stream("GET", f"http://127.0.0.1:{port}/") as response:
                with pytest.raises(HTTPError):
                    response.raise_for_status()

                with pytest.raises(PartialFileError):
                    assert [piece async for piece in response.iter_bytes()] == []
