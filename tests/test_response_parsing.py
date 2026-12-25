import asyncio
import copy
import gzip
import hashlib
import pickle
import time
from pathlib import Path

import pytest

from redc import Client, Response


class RawServer(asyncio.Protocol):
    """Serves one canned raw HTTP/1.1 response per connection, then closes."""

    def __init__(self, payload):
        self.payload = payload

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        if b"\r\n\r\n" not in data:
            return
        self.transport.write(self.payload)
        self.transport.close()


async def serve(payload):
    """Start a raw server for `payload`; returns its base URL."""
    server = await asyncio.get_running_loop().create_server(
        lambda: RawServer(payload), "127.0.0.1", 0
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


def raw(status, headers=(), body=b""):
    """A raw response with exactly the headers given (no Content-Length added)."""
    head = "\r\n".join([status, *headers]) + "\r\n\r\n"
    return head.encode("latin-1") + body


async def test_repeated_headers_are_joined(raw_client):
    payload = raw(
        "HTTP/1.1 200 OK",
        ["Content-Length: 1", "X-A: 1", "X-A: 2", "x-a: 3"],
        b"1",
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.headers["x-a"] == "1, 2, 3"
    assert r.headers["X-A"] == "1, 2, 3"


async def test_repeated_set_cookie_is_a_list(raw_client):
    payload = raw(
        "HTTP/1.1 200 OK",
        [
            "Content-Length: 1",
            "Set-Cookie: a=1; Path=/",
            "Set-Cookie: b=2; HttpOnly",
        ],
        b"1",
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.headers["set-cookie"] == ["a=1; Path=/", "b=2; HttpOnly"]
    assert r.cookies == {"a": "1", "b": "2"}


async def test_interim_response_is_skipped(raw_client):
    payload = (
        b"HTTP/1.1 100 Continue\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-A: 1\r\n\r\n1"
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.headers["x-a"] == "1"
    assert r.content == b"1"
    assert len(r.history) == 1
    assert r.history[0].status_code == 200


async def test_header_value_whitespace(raw_client):
    payload = raw(
        "HTTP/1.1 200 OK",
        [
            "Content-Length: 1",
            "X-Space:    padded value   ",
            "X-Tab:\tvalue\t",
            "X-Empty:",
        ],
        b"1",
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.headers["x-space"] == "padded value"
    assert r.headers["x-tab"] == "value"
    assert r.headers["x-empty"] == ""
    assert r.headers.get("missing") is None


async def test_header_name_case_and_colon_in_value(raw_client):
    payload = raw("HTTP/1.1 200 OK", ["Content-Length: 1", "X-MiXeD: a:b:c"], b"1")
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert "x-mixed" in r.headers
    assert r.headers["x-mixed"] == "a:b:c"


async def test_latin1_header_bytes(raw_client):
    payload = raw(
        "HTTP/1.1 200 OK",
        ["Content-Length: 1", "X-Latin: caf\xe9", "X-\xc9: v"],
        b"1",
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.headers["x-latin"] == "café"
    assert r.headers["x-é"] == "v"


async def test_status_line_without_reason_phrase(raw_client):
    payload = raw("HTTP/1.1 204", ["Content-Length: 0"])
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 204
    assert r.content == b""
    assert r.history[0].status_code == 204
    assert r.history[0].http_version == "1.1"


async def test_many_headers(raw_client):
    headers = ["Content-Length: 1", *[f"X-H{i:03d}: value-{i}" for i in range(120)]]
    async for url in serve(raw("HTTP/1.1 200 OK", headers, b"1")):
        r = await raw_client.get(url)

    assert len(r.headers) == 121
    assert r.headers["x-h119"] == "value-119"


async def test_truncated_body_is_reported(raw_client):
    """Content-Length larger than what the server sends -> curl error 18."""
    payload = raw("HTTP/1.1 200 OK", ["Content-Length: 1000"], b"0123456789")
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == -1
    assert r.curl_code == 18
    assert r.headers == {"content-length": "1000"}
    assert r.content == b"0123456789"


async def test_decoded_body_larger_than_content_length(raw_client):
    """A gzip body decodes to more bytes than Content-Length announces."""
    original = b"y" * 100000
    compressed = gzip.compress(original)
    payload = raw(
        "HTTP/1.1 200 OK",
        ["Content-Encoding: gzip", f"Content-Length: {len(compressed)}"],
        compressed,
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.content == original
    assert hashlib.md5(r.content).hexdigest() == hashlib.md5(original).hexdigest()


async def test_chunked_body(raw_client):
    payload = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.content == b"hello world"


async def test_large_chunked_body_is_intact(raw_client):
    """About 1.7 MiB in uneven chunks, so the body buffer grows many times over."""
    pieces = [
        bytes([65 + (i * 7) % 26]) * (1000 + (i * 913) % 5000) for i in range(500)
    ]
    payload = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        + b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in pieces)
        + b"0\r\n\r\n"
    )
    async for url in serve(payload):
        r = await raw_client.get(url)

    assert r.status_code == 200
    assert r.content == b"".join(pieces)


async def test_head_request_has_no_body(raw_client):
    payload = raw("HTTP/1.1 200 OK", ["Content-Length: 16384"], b"x" * 16384)
    async for url in serve(payload):
        r = await raw_client.head(url)

    assert r.status_code == 200
    assert r.content == b""
    assert r.headers["content-length"] == "16384"


async def test_history_of_final_response(client, server_url):
    r = await client.get("/get")

    assert len(r.history) == 1
    assert r.history[0].status_code == 200
    assert r.history[0].http_version == r.http_version
    assert r.history[0].url is None
    assert r.history[0].headers is r.headers


async def test_history_of_redirects(client):
    r = await client.get("/redirect/3")

    assert r.status_code == 200
    assert r.redirect_count == 3
    assert [h.status_code for h in r.history] == [302, 302, 302]
    # httpbin: /redirect/3 -> /relative-redirect/2 -> /relative-redirect/1 -> /get
    assert [h.url for h in r.history][-1].endswith("/get")
    assert all(h.headers is not r.headers for h in r.history)


async def test_transfer_details_are_built_on_first_use(client):
    r = await client.get("/get")

    assert "primary_ip" not in vars(r)
    assert "primary_ip" in dir(r)
    assert r.primary_ip == "127.0.0.1"
    assert r.elapsed_us > 0
    assert set(Response.__annotations__) <= set(vars(r))

    with pytest.raises(AttributeError, match="no attribute 'missing'"):
        getattr(r, "missing")  # noqa: B009


async def test_transfer_details_keep_assigned_values(client):
    r = await client.get("/get")
    r.elapsed_us = 5

    assert r.primary_ip == "127.0.0.1"
    assert r.elapsed_us == 5


@pytest.mark.parametrize(
    "clone", [copy.copy, copy.deepcopy, lambda r: pickle.loads(pickle.dumps(r))]
)
async def test_response_can_be_copied(client, clone):
    r = await client.get("/redirect/1")
    copied = clone(r)

    assert copied.content == r.content
    assert copied.headers == r.headers
    assert copied.elapsed_us == r.elapsed_us
    assert copied.primary_ip == r.primary_ip
    assert [h.status_code for h in copied.history] == [302]


@pytest.mark.parametrize("compressed", [False, True])
async def test_large_body(raw_client, compressed):
    """Large bodies are written straight into bytes; a decoded one outgrows its Content-Length."""
    body = b"".join(b"%d," % i for i in range(300_000))
    payload = gzip.compress(body) if compressed else body
    lines = [f"Content-Length: {len(payload)}"]

    if compressed:
        assert 65536 < len(payload) < len(body)
        lines.append("Content-Encoding: gzip")

    async for url in serve(raw("HTTP/1.1 200 OK", lines, payload)):
        r = await raw_client.get(url)

        assert r.status_code == 200
        assert r.content == body


async def test_large_body_cut_short(raw_client):
    payload = raw("HTTP/1.1 200 OK", ["Content-Length: 1000000"], b"x" * 500_000)

    async for url in serve(payload):
        r = await raw_client.get(url)

        assert r.status_code == -1
        assert r.curl_code == 18


async def test_transfer_without_network_completes_promptly(backend):
    """file:// transfers finish inside curl_multi_perform(); they must not wait for a poll."""
    url = Path(__file__).as_uri()

    async with Client(
        backend="asyncio" if backend == "async" else backend, allow_file_urls=True
    ) as client:
        start = time.perf_counter()

        for _ in range(20):
            r = await client.get(url)

        elapsed = time.perf_counter() - start

    assert r.curl_code == 0
    assert b"test_transfer_without_network_completes_promptly" in r.content
    # took ~100 ms per request (2 s) when the result waited for the idle poll
    assert elapsed < 1.5


async def test_reading_properties_does_not_keep_response_alive(client):
    """`reason` / `links` used to be wrapped in a global lru_cache that retained
    the last response (and its body) forever."""
    import gc
    import weakref

    r = await client.get(
        "/response-headers?Link=<https://example.com/next>;%20rel=%22next%22"
    )
    assert r.reason == "OK"
    assert r.links[0]["rel"] == "next"
    ref = weakref.ref(r)
    del r
    gc.collect()

    assert ref() is None


async def test_links_are_parsed_once_per_response(client):
    r = await client.get(
        "/response-headers?Link=<https://example.com/a>;%20rel=%22first%22"
    )

    assert r.links is r.links
    assert r.links == [{"url": "https://example.com/a", "rel": "first"}]
