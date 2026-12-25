import asyncio
import io

import pytest

from redc import AsyncBody, Client
from redc.exceptions import UnsupportedProtocolError


@pytest.fixture
def local_file(tmp_path):
    path = tmp_path / "local.txt"
    path.write_bytes(b"redc-file")

    return path


async def test_file_urls_are_off_by_default(client_with_no_base, local_file):
    with pytest.raises(UnsupportedProtocolError):
        await client_with_no_base.get(local_file.as_uri())


async def test_file_url_reads_local_file(backend, local_file):
    async with Client(
        backend="asyncio" if backend == "async" else backend, allow_file_urls=True
    ) as client:
        response = await client.get(local_file.as_uri())

    assert response.content == b"redc-file"


@pytest.mark.parametrize("allow_file_urls", [False, True])
@pytest.mark.parametrize("method", ["PUT", "PATCH", "POST", "GET"])
@pytest.mark.parametrize("name", ["local.txt", "new.txt"])
async def test_file_url_never_writes(
    backend, local_file, allow_file_urls, method, name
):
    path = local_file.with_name(name)

    async def body():
        yield b"overwritten"

    async with Client(
        backend="asyncio" if backend == "async" else backend,
        allow_file_urls=allow_file_urls,
        raise_for_status=True,
    ) as client:
        for data in (io.BytesIO(b"overwritten"), AsyncBody(body()), b"overwritten"):
            with pytest.raises(UnsupportedProtocolError):
                await client.request(method, path.as_uri(), data=data)

    assert local_file.read_bytes() == b"redc-file"
    assert path.exists() == (path == local_file)


async def test_redirect_to_file_stays_blocked_when_file_urls_are_on(
    server_url, backend, local_file
):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        allow_file_urls=True,
        raise_for_status=True,
    ) as client:
        with pytest.raises(UnsupportedProtocolError):
            await client.get(
                f"{server_url}/redirect-to", params={"url": local_file.as_uri()}
            )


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
