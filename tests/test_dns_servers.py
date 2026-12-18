import asyncio
import struct

from redc import Client


async def test_custom_dns_servers_use_local_udp_resolver(backend):
    loop = asyncio.get_running_loop()
    looked_up = loop.create_future()

    class DnsProtocol(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, query, address):
            end = query.index(b"\0", 12) + 5
            question = query[12:end]
            assert question.lower().startswith(b"\x11redc-resolver-udp\x04test\x00")
            kind = struct.unpack("!H", question[-4:-2])[0]
            answer = (
                b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x7f\x00\x00\x01"
                if kind == 1
                else b""
            )
            response = (
                query[:2]
                + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
                + question
                + answer
            )
            self.transport.sendto(response, address)

            if kind == 1 and not looked_up.done():
                looked_up.set_result(True)

    async def reply(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        finally:
            writer.close()

    udp, _ = await loop.create_datagram_endpoint(
        DnsProtocol, local_addr=("127.0.0.1", 0)
    )

    try:
        resolver_port = udp.get_extra_info("sockname")[1]

        async with await asyncio.start_server(reply, "127.0.0.1", 0) as target:
            port = target.sockets[0].getsockname()[1]

            async with Client(
                backend="asyncio" if backend == "async" else backend,
                dns_servers=f"127.0.0.1:{resolver_port}",
                no_proxy="*",
                ip_version="4",
                http_version="1.1",
                timeout=(3, 1),
                raise_for_status=True,
            ) as client:
                response = await client.get(f"http://redc-resolver-udp.test:{port}/")

        assert response.content == b"ok"
        assert looked_up.result()
    finally:
        udp.close()
