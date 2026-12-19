import asyncio
import gc
import os
import sys

import pytest

from redc import Client, Response, StreamCallback
from redc.utils import Headers

LIMIT = 16 * 1024 * 1024


class RawServer(asyncio.Protocol):
    """Serves canned raw HTTP/1.1 responses, one per connection (last one repeats), then closes."""

    def __init__(self, payloads):
        self.payloads = payloads  # shared, so tests can fill placeholders in later

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        if b"\r\n\r\n" not in data:
            return
        payload = self.payloads.pop(0) if len(self.payloads) > 1 else self.payloads[0]
        self.transport.write(payload)
        self.transport.close()


async def serve(payloads):
    if isinstance(payloads, bytes):
        payloads = [payloads]
    server = await asyncio.get_running_loop().create_server(
        lambda: RawServer(payloads), "127.0.0.1", 0
    )
    yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    server.close()
    await server.wait_closed()


@pytest.fixture
async def raw_client(backend):
    """A client without base_url, for absolute URLs served by raw TCP servers."""
    async with Client(
        **({"backend": "threaded"} if backend == "threaded" else {})
    ) as c:
        yield c


class FailingStream:
    def readinto(self, buffer):
        raise OSError("disk on fire")


@pytest.mark.skipif(sys.platform != "linux", reason="Linux epoll")
@pytest.mark.parametrize("reject_epoll", [False, True])
async def test_asyncio_epoll_reader(monkeypatch, reject_epoll):
    loop = asyncio.get_running_loop()
    add_reader = loop.add_reader
    remove_reader = loop.remove_reader
    epoll_fds = []
    removed_fds = []

    def track_reader(fd, callback, *args):
        if os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[eventpoll]":
            epoll_fds.append(fd)

            if reject_epoll:
                raise NotImplementedError

        return add_reader(fd, callback, *args)

    def track_removal(fd):
        if not reject_epoll and fd in epoll_fds:
            removed_fds.append(fd)

        return remove_reader(fd)

    monkeypatch.setattr(loop, "add_reader", track_reader)
    monkeypatch.setattr(loop, "remove_reader", track_removal)

    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    async for url in serve(payload):
        async with Client() as client:
            serial = await client.get(url)

            assert serial.content == b"ok"
            assert not epoll_fds

            first, second = await asyncio.gather(client.get(url), client.get(url))

            assert first.content == second.content == b"ok"

    assert len(epoll_fds) == 1
    assert removed_fds == ([] if reject_epoll else epoll_fds)

    with pytest.raises(OSError):
        os.fstat(epoll_fds[0])


# ---------------------------------------------------------------- trailers
CHUNKED_WITH_TRAILER = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: abc\r\n"
    b"Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n"
    b'7\r\n{"a":1}\r\n0\r\nX-Checksum: deadbeef\r\n\r\n'
)


async def test_trailers_do_not_replace_headers(raw_client):
    async for url in serve(CHUNKED_WITH_TRAILER):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.content == b'{"a":1}'
    assert r.headers == {
        "content-type": "application/json",
        "x-request-id": "abc",
        "transfer-encoding": "chunked",
        "trailer": "X-Checksum",
    }
    assert r.trailers == {"x-checksum": "deadbeef"}
    assert r.history[0].http_version == "1.1"
    assert r.history[0].status_code == 200


async def test_several_trailers(raw_client):
    payload = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"2\r\nok\r\n0\r\nX-A: 1\r\nX-B: 2\r\nX-A: 3\r\n\r\n"
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.headers == {"transfer-encoding": "chunked"}
    assert r.trailers == {"x-a": "1, 3", "x-b": "2"}
    assert r.trailers is r.trailers


async def test_no_trailers(raw_client):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.trailers is not None
    assert len(r.trailers) == 0
    assert isinstance(r.trailers, Headers)


async def test_trailers_after_redirect(raw_client):
    payloads = [None, CHUNKED_WITH_TRAILER]
    async for url in serve(payloads):
        payloads[0] = (
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: "
            + url.encode()
            + b"/final\r\n\r\n"
        )
        r = await raw_client.get(url + "/start")

    assert r.status_code == 200, r.curl_error_message
    assert r.redirect_count == 1
    assert [h.status_code for h in r.history] == [302]
    assert r.headers["content-type"] == "application/json"
    assert r.trailers == {"x-checksum": "deadbeef"}


async def test_trailers_none_without_http_response(raw_client):
    r = await raw_client.get("http://127.0.0.1:1/")  # connection refused

    assert r.status_code == -1
    assert r.headers is None
    assert r.trailers is None


async def test_response_from_raw_header_bytes_with_trailers():
    """Older extensions hand the whole header block over: trailers follow the final response."""
    fields = [None] * 23
    fields[0] = 200
    fields[1] = (
        CHUNKED_WITH_TRAILER.split(b"\r\n\r\n", 1)[0]
        + b"\r\n\r\nX-Checksum: deadbeef\r\n"
    )
    fields[2] = b'{"a":1}'
    fields[3] = "http://example.com/"
    fields[4] = "1.1"
    fields[9] = 0
    fields[19] = 1
    fields[20] = 0
    fields[21] = ""
    fields[22] = b""

    r = Response(*fields)

    assert r.headers["content-type"] == "application/json"
    assert r.headers["trailer"] == "X-Checksum"
    assert r.trailers == {"x-checksum": "deadbeef"}


# ------------------------------------------------------- callback exceptions
async def test_upload_stream_error_is_raised(raw_client):
    """The exception used to unwind through libcurl: hung on asyncio, aborted the process on threaded."""
    async for url in serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"):
        with pytest.raises(OSError, match="disk on fire"):
            await raw_client.post(url, data=FailingStream())


async def test_multipart_stream_error_is_raised(raw_client):
    async for url in serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"):
        with pytest.raises(OSError, match="disk on fire"):
            await raw_client.post(url, files={"file": ("a.bin", FailingStream())})


# ------------------------------------------------------------------ lifetime
async def test_cancellation_during_completion(raw_client, backend, monkeypatch):
    errors = []
    monkeypatch.setattr(sys, "unraisablehook", errors.append)
    loop = asyncio.get_running_loop()

    def cancel_on_chunk(data, size):
        if backend == "threaded":
            loop.call_soon_threadsafe(task.cancel)
        else:
            task.cancel()

    async for url in serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"):
        task = asyncio.create_task(
            raw_client.get(url, stream_callback=StreamCallback(cancel_on_chunk))
        )
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 3)

        response = await raw_client.get(url)
        assert response.content == b"ok"

    assert errors == []


async def test_destroying_threaded_client_with_request_in_flight(backend, server_url):
    """~RedC() used to join the worker while holding the GIL the worker needed -> deadlock."""
    c = Client(**({"backend": "threaded"} if backend == "threaded" else {}))
    task = asyncio.ensure_future(
        c.get(server_url + "/delay/2")
    )  # still running on the worker
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)

    del task, c  # destructor joins the worker here

    assert True


async def test_dropping_client_after_timeout(backend, server_url):
    c = Client(**({"backend": "threaded"} if backend == "threaded" else {}))
    # asyncio.TimeoutError is the builtin only since Python 3.11.
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(c.get(server_url + "/delay/2"), timeout=0.2)

    del c  # the /delay/2 request is still running on the worker


async def test_closing_threaded_client_with_request_in_flight(backend, server_url):
    c = Client(**({"backend": "threaded"} if backend == "threaded" else {}))
    task = asyncio.ensure_future(c.get(server_url + "/delay/2"))
    await asyncio.sleep(0.05)

    await asyncio.wait_for(c.close(), 5)
    done, pending = await asyncio.wait({task}, timeout=5)

    assert task in done
    assert task.cancelled() or task.exception() is not None


async def test_collecting_client_with_in_flight_requests(backend, server_url):
    c = Client(**({"backend": "threaded"} if backend == "threaded" else {}))
    tasks = [asyncio.ensure_future(c.get(server_url + "/delay/1")) for _ in range(4)]
    await asyncio.sleep(0.05)
    del tasks, c
    gc.collect()

    await asyncio.sleep(0.2)
    gc.collect()

    assert gc.garbage == []


# ------------------------------------------------------------------ size limit
async def test_body_over_limit_is_rejected_before_download(raw_client):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (LIMIT + 1)
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == -1
    assert r.curl_code == 63
    assert r.content == b""


async def test_text_honors_content_type_charset(raw_client):
    payload = (
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n"
        b'Content-Type: text/plain; charset="ISO-8859-1"\r\n\r\ncaf\xe9'
    )

    async for url in serve(payload):
        response = await raw_client.get(url)

    assert response.charset == "iso-8859-1"
    assert response.text == "café"
    assert response.decode("latin-1") == "café"
