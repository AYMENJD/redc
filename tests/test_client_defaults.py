import asyncio
import shutil
import ssl
import subprocess
from pathlib import Path

import pytest
import pytest_asyncio
from conftest import CERT_DIR, _reply_ok, backend_kwargs

from redc import Client
from redc.exceptions import CurlError, HTTPError

KEY = CERT_DIR / "localhost-key.pem"


async def test_client_proxy(recorder, backend):
    async with Client(
        proxy_url=recorder.url, http_version="1.1", **backend_kwargs(backend)
    ) as client:
        assert (await client.get("http://redc.invalid/a")).status_code == 200
        assert (await client.get(f"{recorder.url}/b", proxy_url="")).ok

    lines = [raw.split(b"\r\n")[0] for raw in recorder.requests]
    assert lines == [b"GET http://redc.invalid/a HTTP/1.1", b"GET /b HTTP/1.1"]


async def test_client_auth(recorder, backend):
    async with Client(
        auth="token", http_version="1.1", **backend_kwargs(backend)
    ) as client:
        await client.get(recorder.url)
        await client.get(recorder.url, auth=("a", "b"))
        await client.get(recorder.url, auth="")

        async with client.stream("GET", recorder.url) as response:
            assert response.status_code == 200

    sent = [
        [line for line in raw.split(b"\r\n") if line.startswith(b"Authorization")]
        for raw in recorder.requests
    ]
    bearer = [b"Authorization: Bearer token"]
    assert sent == [bearer, [b"Authorization: Basic YTpi"], [], bearer]


async def test_client_verify(tls_server, backend):
    async with Client(verify=False, **backend_kwargs(backend)) as client:
        assert (await client.get(tls_server)).text == "ok"
        assert not (await client.get(tls_server, verify=True)).ok


async def test_websocket_uses_client_auth(recorder, backend):
    url = recorder.url.replace("http", "ws")

    async with Client(auth=("a", "b"), **backend_kwargs(backend)) as client:
        for auth in (None, "token", ""):
            with pytest.raises((CurlError, HTTPError, RuntimeError)):
                async with client.websocket(url, auth=auth):
                    pass

    assert b"Authorization: Basic YTpi\r\n" in recorder.requests[0]
    assert b"Authorization: Bearer token\r\n" in recorder.requests[1]
    assert b"Authorization" not in recorder.requests[2]


@pytest_asyncio.fixture
async def mtls_server(tls_cert):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert, KEY)
    context.load_verify_locations(tls_cert)
    context.verify_mode = ssl.CERT_REQUIRED
    server = await asyncio.start_server(_reply_ok, "127.0.0.1", 0, ssl=context)

    yield f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}"

    server.close()
    await server.wait_closed()


@pytest.mark.parametrize("kind", ["pair", "combined", "password", "missing"])
async def test_client_cert(mtls_server, tls_cert, tmp_path, backend, kind):
    client_cert = None

    if kind == "pair":
        client_cert = (Path(tls_cert), KEY)
    elif kind == "combined":
        client_cert = tmp_path / "combined.pem"
        client_cert.write_bytes(Path(tls_cert).read_bytes() + KEY.read_bytes())
    elif kind == "password":
        openssl = shutil.which("openssl")

        if openssl is None:
            pytest.skip("needs the openssl command")

        encrypted = tmp_path / "key.pem"
        command = [openssl, "pkey", "-in", KEY, "-aes256", "-passout", "pass:secret"]
        subprocess.run([*command, "-out", encrypted], check=True)
        client_cert = (tls_cert, encrypted, "secret")

    async with Client(
        cert=tls_cert, client_cert=client_cert, **backend_kwargs(backend)
    ) as client:
        response = await client.get(mtls_server)
        assert response.ok is (client_cert is not None)

        # The server speaks no WebSocket, but it only answers after the handshake.
        with pytest.raises((CurlError, RuntimeError)) as raised:
            async with client.websocket(mtls_server.replace("https", "wss")):
                pass

        assert ("200" in str(raised.value)) is (client_cert is not None)


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"proxy_url": 1}, TypeError),
        ({"verify": None}, TypeError),
        ({"auth": 1}, TypeError),
        ({"client_cert": 1}, TypeError),
        ({"client_cert": ("a", "b", 1)}, TypeError),
        ({"client_cert": ()}, ValueError),
        ({"client_cert": ("a", "")}, ValueError),
        ({"client_cert": "a\0"}, ValueError),
    ],
)
async def test_invalid_defaults_raise(options, error):
    with pytest.raises(error):
        Client(**options)
