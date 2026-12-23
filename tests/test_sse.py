import asyncio

import pytest

from redc import Client


@pytest.mark.parametrize("timeout_kwargs", [{}, {"timeout": 2}])
async def test_sse_parses_split_lines_and_utf8(backend, timeout_kwargs):
    chunks = [
        b"\xef\xbb",
        b'\xbfid: first\r\ndata: {"value": "caf\xc3',
        b'\xa9"}\r\nretry: 200\r',
        b"\n\r\nevent: update\ndata: one\ndata: two\n\nid: ignored\0id\ndata: unfinished",
    ]

    async def handle(reader, writer):
        try:
            request = (await reader.readuntil(b"\r\n\r\n")).lower()
            assert b"accept: text/event-stream" in request
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
                + f"Content-Length: {sum(map(len, chunks))}\r\n\r\n".encode()
            )

            for chunk in chunks:
                writer.write(chunk)
                await writer.drain()
                await asyncio.sleep(0.01)
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="1.1",
        ) as client:
            async with client.sse(
                f"http://127.0.0.1:{port}/", read_timeout=2, **timeout_kwargs
            ) as events:
                first, second = [event async for event in events]

    assert first.json() == {"value": "café"}
    assert first.event == "message"
    assert first.id == second.id == "first"
    assert first.retry == second.retry == 200
    assert second.event == "update"
    assert second.data == "one\ntwo"
