import asyncio
from email.parser import BytesParser
from email.policy import default
from io import BytesIO

import pytest

from redc import Client


async def test_file_upload_bytes(client):
    r = await client.post(
        "/post",
        files={"file": b"hello world"},
    )

    assert r.status_code == 200
    data = r.json()

    assert "file" in data["files"]
    assert data["files"]["file"] == "hello world"


async def test_file_upload_tuple(client):
    r = await client.post(
        "/post",
        files={"file": ("test.txt", b"abc", "text/plain")},
    )

    assert r.status_code == 200
    data = r.json()

    assert "file" in data["files"]
    assert data["files"]["file"] == "abc"


async def test_file_upload_tuple_io(client):
    r = await client.post(
        "/post",
        files={"file": ("test.txt", BytesIO(b"hello world"), "text/plain")},
    )

    assert r.status_code == 200
    data = r.json()

    assert "file" in data["files"]
    assert data["files"]["file"] == "hello world"


async def test_file_upload_io(client):
    r = await client.post(
        "/post",
        files={"file": BytesIO(b"hello world")},
    )

    assert r.status_code == 200
    data = r.json()

    assert "file" in data["files"]
    assert data["files"]["file"] == "hello world"


@pytest.mark.parametrize("multipart", [False, True])
async def test_upload_reader_can_keep_buffer(client, multipart):
    payload = b"buffer ownership test"
    retained = []

    class Reader(BytesIO):
        def readinto(self, destination):
            assert isinstance(destination.obj, bytearray)
            count = super().readinto(destination)
            retained.append(destination[:count])
            destination.release()
            return count

    reader = Reader(payload)

    if multipart:
        response = await client.post("/post", files={"file": ("data.txt", reader)})
        assert response.json()["files"]["file"] == payload.decode()
    else:
        response = await client.put("/put", data=reader)
        assert response.json()["data"] == payload.decode()

    assert b"".join(retained) == payload


async def test_repeated_multipart_fields(backend):
    received = asyncio.get_running_loop().create_future()

    async def handle(reader, writer):
        try:
            headers = await reader.readuntil(b"\r\n\r\n")
            message = BytesParser(policy=default).parsebytes(
                headers.split(b"\r\n", 1)[1]
            )
            body = await reader.readexactly(int(message["Content-Length"]))
            message = BytesParser(policy=default).parsebytes(
                headers.split(b"\r\n", 1)[1] + body
            )
            received.set_result(
                [
                    (
                        part.get_param("name", header="Content-Disposition"),
                        part.get_filename(),
                        part.get_payload(decode=True),
                    )
                    for part in message.iter_parts()
                ]
            )
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend, http_version="1.1"
        ) as client:
            response = await client.post(
                f"http://127.0.0.1:{port}/",
                files=[
                    ("images", ("one.txt", b"one")),
                    ("images", ("two.txt", b"two")),
                ],
            )

    assert response.status_code == 200
    assert received.result() == [
        ("images", "one.txt", b"one"),
        ("images", "two.txt", b"two"),
    ]
