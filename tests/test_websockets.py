import asyncio
import base64
import hashlib
import ssl
import sys
import tempfile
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


async def upgrade(reader, writer):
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
    await writer.drain()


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
            await upgrade(reader, writer)
            writer.write(b"\x01\x02h\xc3\x89\x01!")
            await writer.drain()
            frames = [await receive_frame(reader)]

            writer.write(b"\x80\x04\xa9llo")
            await writer.drain()
            frames.append(await receive_frame(reader))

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
            async with client.websocket(
                f"{scheme}://127.0.0.1:{port}/", timeout=3
            ) as socket:
                assert await asyncio.wait_for(socket.recv(), 3) == "héllo"
                await asyncio.wait_for(socket.send(binary), 3)
                assert await asyncio.wait_for(socket.recv(), 3) == b"abc"
                assert await asyncio.wait_for(socket.recv(), 3) is None

        assert await asyncio.wait_for(result, 3) == [
            (10, b"!"),
            (2, binary),
            (8, b"\x03\xe8"),
        ]


@pytest.mark.parametrize("use_fallback", [False, True])
async def test_websocket_reader_reuse_and_buffered_messages(monkeypatch, use_fallback):
    loop = asyncio.get_running_loop()

    if (
        not use_fallback
        and sys.platform == "win32"
        and isinstance(loop, asyncio.ProactorEventLoop)
    ):
        pytest.skip("Requires an asyncio selector loop")

    replies = asyncio.Queue()
    add_reader = loop.add_reader
    remove_reader = loop.remove_reader
    registered = []
    reader_removed = asyncio.Event()

    def track_reader(fd, callback):
        if use_fallback:
            raise NotImplementedError

        registered.append(fd)
        add_reader(fd, callback)

    def track_removal(fd):
        reader_removed.set()
        return remove_reader(fd)

    async def receive_replies(socket):
        for value in (b"a", b"b"):
            loop.call_soon(replies.put_nowait, b"\x82\x01" + value)
            assert await socket.recv() == value

        assert len(registered) == (0 if use_fallback else 1)
        replies.put_nowait(b"\x82\x00\x01\x00\x80\x01c\x82\x01d")

        if not use_fallback:
            await reader_removed.wait()

        for expected in (b"", "c", b"d"):
            assert await socket.recv() == expected

    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)

            while (reply := await replies.get()) is not None:
                writer.write(reply)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        try:
            async with Client() as client:
                async with client.websocket(f"ws://127.0.0.1:{port}/") as socket:
                    with monkeypatch.context() as patch:
                        patch.setattr(loop, "add_reader", track_reader)
                        patch.setattr(loop, "remove_reader", track_removal)

                        await asyncio.wait_for(receive_replies(socket), 3)
        finally:
            replies.put_nowait(None)


@pytest.mark.parametrize("cancel_receive", [False, True])
async def test_websocket_unregisters_reader_on_close(monkeypatch, cancel_receive):
    loop = asyncio.get_running_loop()

    if sys.platform == "win32" and isinstance(loop, asyncio.ProactorEventLoop):
        pytest.skip("Requires an asyncio selector loop")

    remove_reader = loop.remove_reader
    removed = []

    def track_removal(fd):
        removed.append(fd)
        return remove_reader(fd)

    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client() as client:
            async with client.websocket(f"ws://127.0.0.1:{port}/") as socket:
                with monkeypatch.context() as patch:
                    patch.setattr(loop, "remove_reader", track_removal)
                    receive = asyncio.create_task(socket.recv())
                    await asyncio.sleep(0)

                    if cancel_receive:
                        receive.cancel()
                        with pytest.raises(asyncio.CancelledError):
                            await receive
                    else:
                        await socket.aclose()
                        with pytest.raises(ConnectionError):
                            await asyncio.wait_for(receive, 3)

                    assert removed == [socket._fd]
                    assert await socket.recv() is None


@pytest.mark.parametrize("frames", [b"\x82\x03abc", b"\x02\x02ab\x80\x01c"])
async def test_websocket_receive_message_limit(frames):
    close_frame = asyncio.get_running_loop().create_future()

    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            writer.write(frames)
            await writer.drain()
            close_frame.set_result(await receive_frame(reader))
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client() as client:
            async with client.websocket(
                f"ws://127.0.0.1:{port}/", max_message_bytes=2
            ) as socket:
                with pytest.raises(ValueError, match="exceeds max_message_bytes"):
                    await asyncio.wait_for(socket.recv(), 3)

                assert await asyncio.wait_for(close_frame, 3) == (8, b"\x03\xf1")


async def test_websocket_rejects_wrong_public_key_pin(tls_server, tls_cert, backend):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        ca_bundle=Path(tls_cert).read_bytes(),
        pinned_public_key="sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ) as client:
        with pytest.raises(RuntimeError, match="(?i)(pinned|public key)"):
            async with client.websocket(tls_server.replace("https://", "wss://", 1)):
                pytest.fail("The WebSocket must reject a mismatched pin")


@pytest.mark.skipif(not ssl.HAS_TLSv1_3, reason="Server must also offer TLS 1.3")
async def test_websocket_inherits_tls_settings(tls_cert, backend):
    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            version = writer.get_extra_info("ssl_object").version().encode()
            writer.write(bytes([0x81, len(version)]) + version)
            await writer.drain()
            await reader.read()
        finally:
            writer.close()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert, Path(tls_cert).with_name("localhost-key.pem"))
    context.set_ecdh_curve("prime256v1")

    async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            cert=tls_cert,
            tls_version="1.2",
            tls_version_max="1.2",
            tls_groups="P-256",
        ) as client:
            async with client.websocket(f"wss://127.0.0.1:{port}/") as socket:
                assert await asyncio.wait_for(socket.recv(), 3) == "TLSv1.2"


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


async def test_websocket_iterates_over_messages(backend):
    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            writer.write(b"\x81\x01a\x82\x01b\x88\x02\x03\xe8")
            await writer.drain()
            await receive_frame(reader)
        finally:
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend
        ) as client:
            async with client.websocket(f"ws://127.0.0.1:{port}") as socket:
                messages = [message async for message in socket]

    assert messages == ["a", b"b"]


@pytest.mark.parametrize(
    "frames",
    [b"\x01\x00" + b"\x00\x00" * 1000 + b"\x80\x04done", b"\x8a\x00" * 1000],
    ids=["empty fragments", "pongs"],
)
async def test_websocket_limits_the_frames_read_at_once(frames):
    loop = asyncio.get_running_loop()

    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            writer.write(frames + b"\x81\x04done")
            await writer.drain()
            await reader.read()
        finally:
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client() as client:
            async with client.websocket(f"ws://127.0.0.1:{port}/") as socket:
                deadline = loop.time() + 3

                while (value := socket._native.recv(1024)) is None:
                    assert loop.time() < deadline
                    await asyncio.sleep(0.01)

                assert value is False
                assert await asyncio.wait_for(socket.recv(), 3) == "done"


async def test_websocket_buffered_messages_let_other_tasks_run():
    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            writer.write(b"\x82\x01a" * 1000)
            await writer.drain()
            await reader.read()
        finally:
            writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client() as client:
            async with client.websocket(f"ws://127.0.0.1:{port}/") as socket:
                assert await asyncio.wait_for(socket.recv(), 3) == b"a"
                other = asyncio.Event()
                asyncio.get_running_loop().call_soon(other.set)

                for _ in range(500):
                    assert await socket.recv() == b"a"

                assert other.is_set()


@pytest.mark.parametrize(
    "options", [{"interface": "redc-missing0"}, {"ip_version": "6"}]
)
async def test_websocket_inherits_interface_and_ip_version(backend, options):
    connections = []

    async def serve(reader, writer):
        connections.append(writer)
        writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend, **options
        ) as client:
            with pytest.raises(RuntimeError):
                async with client.websocket(f"ws://localhost:{port}/", timeout=3):
                    pytest.fail("The WebSocket must use the options of the client")

    assert connections == []


@pytest.mark.skipif(sys.platform == "win32", reason="Requires Unix sockets")
async def test_websocket_inherits_unix_socket(backend):
    async def serve(reader, writer):
        try:
            await upgrade(reader, writer)
            writer.write(b"\x81\x04unix")
            await writer.drain()
            await reader.read()
        finally:
            writer.close()

    # tmp_path is too long for a Unix socket on macOS
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory) / "ws.sock")

        async with await asyncio.start_unix_server(serve, path):
            async with Client(
                backend="asyncio" if backend == "async" else backend, unix_socket=path
            ) as client:
                async with client.websocket("ws://localhost/", timeout=3) as socket:
                    assert await asyncio.wait_for(socket.recv(), 3) == "unix"


async def test_websocket_inherits_dns_servers(backend):
    queries = []

    class Resolver(asyncio.DatagramProtocol):
        def datagram_received(self, query, address):
            queries.append(query)

    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        Resolver, local_addr=("127.0.0.1", 0)
    )

    try:
        async with Client(
            backend="asyncio" if backend == "async" else backend,
            dns_servers=f"127.0.0.1:{udp.get_extra_info('sockname')[1]}",
            no_proxy="*",
        ) as client:
            with pytest.raises(RuntimeError):
                async with client.websocket("ws://redc-ws-dns.test/", timeout=1):
                    pytest.fail("The resolver does not answer")
    finally:
        udp.close()

    assert any(b"\x0bredc-ws-dns\x04test" in query for query in queries)


async def test_websocket_inherits_doh_url(backend):
    connected = asyncio.Event()

    async def resolve(reader, writer):
        connected.set()
        writer.close()

    async with await asyncio.start_server(resolve, "127.0.0.1", 0) as resolver:
        port = resolver.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            doh_url=f"https://127.0.0.1:{port}/dns-query",
            no_proxy="*",
        ) as client:
            with pytest.raises(RuntimeError):
                async with client.websocket("ws://redc-ws-doh.test/", timeout=3):
                    pytest.fail("The resolver closes the connection")

    assert connected.is_set()


async def test_websocket_inherits_netrc_file(tmp_path, backend, recorder):
    creds = tmp_path / "netrc"
    creds.write_text("machine 127.0.0.1 login user password pass\n")
    creds.chmod(0o600)
    url = recorder.url.replace("http://", "ws://", 1)

    async with Client(
        backend="asyncio" if backend == "async" else backend, netrc_file=creds
    ) as client:
        for options in ({}, {"auth": "token"}, {"headers": {"Authorization": "own"}}):
            with pytest.raises(RuntimeError):
                async with client.websocket(url, timeout=3, **options):
                    pytest.fail("The server does not upgrade")

    lines = [
        line.split(b": ", 1)[1]
        for request in recorder.requests
        for line in request.split(b"\r\n")
        if line.lower().startswith(b"authorization:")
    ]
    assert lines == [b"Basic dXNlcjpwYXNz", b"Bearer token", b"own"]
