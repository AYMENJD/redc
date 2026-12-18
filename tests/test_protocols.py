import asyncio
import tempfile

import pytest

from redc import Client
from redc.exceptions import UnsupportedProtocolError


async def test_file_url_reads_local_file(client_with_no_base):
    with tempfile.NamedTemporaryFile() as local:
        local.write(b"redc-file")
        local.flush()
        response = await client_with_no_base.get(f"file://{local.name}")
    assert response.content == b"redc-file"


async def test_redirect_off_http_rejected(client):
    with pytest.raises(UnsupportedProtocolError):
        await client.get("/redirect-to", params={"url": "file:///etc/passwd"})


async def test_http2_prior_knowledge_sends_preface(backend):
    preface = asyncio.get_running_loop().create_future()

    async def handle(reader, writer):
        try:
            preface.set_result(await reader.readexactly(24))
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="2-prior-knowledge",
        ) as client:
            await client.get(f"http://127.0.0.1:{port}/", timeout=(2, 1))

        assert preface.result() == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
