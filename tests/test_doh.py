import asyncio
import ssl
import struct
from pathlib import Path

from redc import Client


async def test_doh_resolves_through_https(tls_cert, backend, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "*")
    queried = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert, Path(tls_cert).with_name("localhost-key.pem"))

    async def resolve(reader, writer):
        try:
            headers = await reader.readuntil(b"\r\n\r\n")
            length = next(
                int(line.split(b":", 1)[1])
                for line in headers.splitlines()
                if line.lower().startswith(b"content-length:")
            )
            question = await reader.readexactly(length)
            assert question[12:].startswith(b"\x12redc-resolver-test\x07invalid\x00")
            kind = struct.unpack_from("!H", question, len(question) - 4)[0]
            queried.append(kind)
            answer = b""

            if kind == 1:
                answer = (
                    b"\xc0\x0c"
                    + struct.pack("!HHIH", 1, 1, 60, 4)
                    + b"\x7f\x00\x00\x01"
                )

            response = (
                question[:2]
                + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
                + question[12:]
                + answer
            )
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                + f"Content-Length: {len(response)}\r\nConnection: close\r\n\r\n".encode()
                + response
            )
            await writer.drain()
        finally:
            writer.close()

    async def origin(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            assert b"Host: redc-resolver-test.invalid" in request
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        finally:
            writer.close()

    async with (
        await asyncio.start_server(resolve, "127.0.0.1", 0, ssl=context) as resolver,
        await asyncio.start_server(origin, "127.0.0.1", 0) as target,
    ):
        resolver_port = resolver.sockets[0].getsockname()[1]
        target_port = target.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            doh_url=f"https://127.0.0.1:{resolver_port}/dns-query",
            cert=tls_cert,
            ip_version="4",
            http_version="1.1",
            raise_for_status=True,
        ) as client:
            response = await client.get(
                f"http://redc-resolver-test.invalid:{target_port}/"
            )

    assert response.content == b"ok"
    assert 1 in queried
