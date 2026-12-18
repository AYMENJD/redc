import asyncio
import base64
import hashlib
import ssl
from pathlib import Path

import pytest

from redc import Client


async def receive_frame(reader):
    first, second = await reader.readexactly(2)
    assert second & 128
    length = second & 127

    if length in (126, 127):
        length = int.from_bytes(
            await reader.readexactly(2 if length == 126 else 8), "big"
        )

    mask = await reader.readexactly(4)
    payload = bytes(
        value ^ mask[index % 4]
        for index, value in enumerate(await reader.readexactly(length))
    )

    return first & 15, payload


@pytest.mark.parametrize(
    "secure, pem, pin",
    [
        (False, False, False),
        (True, False, False),
        (True, True, False),
        (True, True, True),
    ],
)
async def test_websocket_fragments_messages_and_close(
    backend, secure, pem, pin, tls_cert
):
    result = asyncio.get_running_loop().create_future()
    binary = bytes(range(256)) * 512

    async def serve(reader, writer):
        try:
            handshake = await reader.readuntil(b"\r\n\r\n")
            key = next(
                line.split(b":", 1)[1].strip()
                for line in handshake.splitlines()
                if line.lower().startswith(b"sec-websocket-key:")
            )
            accept = base64.b64encode(
                hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
            )
            writer.write(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            writer.write(b"\x01\x03hel\x89\x01!\x80\x02lo")
            await writer.drain()
            frames = [await receive_frame(reader), await receive_frame(reader)]
            writer.write(b"\x82\x03abc\x88\x02\x03\xe8")
            await writer.drain()
            frames.append(await receive_frame(reader))
            result.set_result(frames)
        except BaseException as exc:
            if not result.done():
                result.set_exception(exc)
        finally:
            writer.close()

    context = None

    if secure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls_cert, Path(tls_cert).with_name("localhost-key.pem"))

    scheme = "wss" if secure else "ws"

    async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            cert=tls_cert if secure and not pem else None,
            ca_bundle=Path(tls_cert).read_bytes() if pem else None,
            pinned_public_key="sha256//bvF6hPaxhJ/jybvWJu1rLOLVXaSTfQDegU/Ey0jzQuU="
            if pin
            else None,
        ) as client:
            async with client.websocket(f"{scheme}://127.0.0.1:{port}/") as socket:
                assert await asyncio.wait_for(socket.recv(), 3) == "hello"
                await asyncio.wait_for(socket.send(binary), 3)
                assert await asyncio.wait_for(socket.recv(), 3) == b"abc"
                assert await asyncio.wait_for(socket.recv(), 3) is None

        assert await asyncio.wait_for(result, 3) == [
            (10, b"!"),
            (2, binary),
            (8, b"\x03\xe8"),
        ]


async def test_websocket_rejects_wrong_public_key_pin(tls_server, tls_cert, backend):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        ca_bundle=Path(tls_cert).read_bytes(),
        pinned_public_key="sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ) as client:
        with pytest.raises(RuntimeError, match="(?i)(pinned|public key)"):
            async with client.websocket(tls_server.replace("https://", "wss://", 1)):
                pytest.fail("The WebSocket must reject a mismatched pin")


async def test_websocket_requires_ocsp_staple(tls_server, tls_cert, backend):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        ca_bundle=Path(tls_cert).read_bytes(),
        require_ocsp_staple=True,
    ) as client:
        url = tls_server.replace("https://", "wss://", 1)

        with pytest.raises(RuntimeError, match="OCSP"):
            async with client.websocket(url):
                pytest.fail("The WebSocket must reject a missing OCSP staple")

        with pytest.raises(ValueError, match="verification"):
            async with client.websocket(url, verify=False):
                pytest.fail("OCSP requires certificate verification")
