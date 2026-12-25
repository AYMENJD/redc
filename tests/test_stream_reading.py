import asyncio
import gzip
import time

import pytest

from redc import Client
from redc.exceptions import HTTPError


async def _lines(client, url, **options):
    async with client.stream("GET", url) as response:
        return [line async for line in response.iter_lines(**options)]


async def test_stream_read(http1_client, recorder):
    recorder.reply("/", 200, body=b"abc" * 1000)

    async with http1_client.stream("GET", recorder.url) as response:
        assert response.ok
        assert repr(response) == "<StreamResponse [200 OK]>"
        assert await response.read() == b"abc" * 1000
        assert response.completed_response.ok

        with pytest.raises(RuntimeError, match="already been consumed"):
            await response.read()


async def test_stream_error_status(http1_client, recorder):
    recorder.reply("/", 404)

    async with http1_client.stream("GET", recorder.url) as response:
        assert not response.ok
        assert response.reason == "Not Found"

        with pytest.raises(HTTPError):
            response.raise_for_status()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b"", []),
        (b"\n", [""]),
        (b"a", ["a"]),
        (b"a\nb\r\n\nc", ["a", "b", "", "c"]),
        (b"a\rb\n", ["a\rb"]),
        ("é\u2028é\n".encode(), ["é\u2028é"]),
        (b"x" * 100_000 + b"\n" + b"y" * 100_000, ["x" * 100_000, "y" * 100_000]),
    ],
)
async def test_iter_lines(http1_client, recorder, body, expected):
    recorder.reply("/", 200, body=body)
    assert await _lines(http1_client, recorder.url) == expected


async def test_iter_lines_encoding(http1_client, recorder):
    recorder.reply(
        "/", 200, [("Content-Type", "text/plain; charset=latin-1")], b"\xe9\n"
    )
    assert await _lines(http1_client, recorder.url) == ["é"]
    assert await _lines(http1_client, recorder.url, encoding="cp1251") == ["й"]

    with pytest.raises(ValueError, match="utf-16"):
        await _lines(http1_client, recorder.url, encoding="utf-16")


@pytest.mark.parametrize("body", [b"abcd\n", b"abcd", b"a\nabcd\nb"])
async def test_iter_lines_limit(http1_client, recorder, body):
    recorder.reply("/", 200, body=body)

    with pytest.raises(ValueError, match="max_line_bytes"):
        await _lines(http1_client, recorder.url, max_line_bytes=3)


async def test_iter_lines_across_chunks(http1_client, recorder):
    async def serve(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")

        for part in (b"on", b"e\r", b"\ntw", b"o\n\xc3", b"\xa9"):
            writer.write(part)
            await writer.drain()
            await asyncio.sleep(0.01)

        writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        assert await _lines(http1_client, url) == ["one", "two", "é"]


@pytest.mark.parametrize("mode", ["lines", "sse"])
async def test_other_tasks_run_during_a_flood_of_lines(backend, mode):
    body = gzip.compress(b"\n" * 5_000_000)
    longest = 0.0

    async def serve(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Content-Encoding: gzip\r\nConnection: close\r\n\r\n" + body
        )
        await writer.drain()
        writer.close()

    async def measure():
        nonlocal longest
        last = time.perf_counter()

        while True:
            await asyncio.sleep(0)
            now = time.perf_counter()
            longest = max(longest, now - last)
            last = now

    async def read(client, url):
        if mode == "sse":
            async with client.sse(url) as events:
                return [event async for event in events]

        async with client.stream("GET", url) as response:
            async for _ in response.iter_lines():
                pass

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"

        async with Client(
            backend="asyncio" if backend == "async" else backend
        ) as client:
            task = asyncio.create_task(measure())

            try:
                await read(client, url)
            finally:
                task.cancel()

    # Without a turn for other tasks, the whole body is parsed in one go.
    assert longest < 0.5
