import asyncio
import ssl
from pathlib import Path

from redc import CURL_VERSION, Client


async def reply(reader, writer):
    try:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def main():
    cert_dir = Path("tests/certs")
    cert = cert_dir / "localhost.pem"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, cert_dir / "localhost-key.pem")

    async with Client(
        backend="threaded", http_version="1.1", ca_bundle=cert, no_proxy="*"
    ) as client:
        version = client.curl_version
        print(version)

        build = version.splitlines()[0]
        assert build.split()[0] == f"libcurl/{CURL_VERSION}", build

        for dependency in (
            "AWS-LC/",
            ".zlib-ng",
            "brotli/",
            "zstd/",
            "c-ares/",
            "libpsl/",
            "nghttp2/",
            "ngtcp2/",
            "nghttp3/",
        ):
            assert dependency in build, f"Missing {dependency} in {build}"

        for feature in ("HTTP2", "HTTP3", "PSL", "wss"):
            assert feature in version.split(), f"Missing {feature} in {version}"

        server = await asyncio.start_server(reply, "127.0.0.1", 0, ssl=context)
        async with server:
            port = server.sockets[0].getsockname()[1]
            response = await client.get(f"https://127.0.0.1:{port}/", timeout=(5, 5))

            assert response.status_code == 200, response.status_code
            assert response.content == b"ok", response.content


if __name__ == "__main__":
    asyncio.run(main())
