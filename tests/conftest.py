import asyncio
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest
import pytest_asyncio

from redc import Client

CERT_DIR = Path(__file__).parent / "certs"


def get_free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(host, port, timeout=10):
    start = time.time()
    while time.time() - start < timeout:
        with socket.socket() as s:
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


@pytest.fixture(scope="session", autouse=True)
def httpbin_server():
    host = "127.0.0.1"
    port = get_free_port()

    base_url = f"http://{host}:{port}"

    cmd = [
        sys.executable,
        "-m",
        "waitress",
        f"--listen={host}:{port}",
        "httpbin.core:app",
    ]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    if not wait_for_server(host, port):
        stdout, stderr = proc.communicate(timeout=5)
        raise RuntimeError(
            f"httpbin failed to start\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        )

    yield base_url

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@pytest.fixture(scope="session")
def server_url(httpbin_server):
    return httpbin_server


@pytest.fixture(
    scope="session", params=["async", "threaded"], ids=["async", "threaded"]
)
def backend(request):
    return request.param


def backend_kwargs(backend):
    return {"backend": "threaded"} if backend == "threaded" else {}


@pytest_asyncio.fixture(scope="session")
async def client(server_url, backend):
    async with Client(
        base_url=server_url,
        raise_for_status=True,
        **backend_kwargs(backend),
    ) as c:
        yield c


@pytest_asyncio.fixture(scope="session")
async def client_with_cookies(server_url, backend):
    async with Client(
        base_url=server_url,
        persist_cookies=True,
        raise_for_status=True,
        **backend_kwargs(backend),
    ) as c:
        yield c


@pytest_asyncio.fixture(scope="session")
async def client_with_no_base(backend):
    async with Client(
        raise_for_status=True,
        **backend_kwargs(backend),
    ) as c:
        yield c


async def _reply_ok(reader, writer):
    # One response per connection, so every request needs a fresh handshake.
    try:
        while True:
            line = await reader.readline()
            if line in (b"", b"\r\n", b"\n"):
                break
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass  # the client rejected the handshake, for example with an unknown group
    finally:
        writer.close()


@pytest.fixture(scope="session")
def tls_cert():
    return str(CERT_DIR / "localhost.pem")


@pytest.fixture(scope="session")
def tls_context(tls_cert):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert, CERT_DIR / "localhost-key.pem")
    return context


@pytest_asyncio.fixture(scope="session")
async def tls_server(tls_context):
    server = await asyncio.start_server(_reply_ok, "127.0.0.1", 0, ssl=tls_context)
    port = server.sockets[0].getsockname()[1]

    yield f"https://127.0.0.1:{port}"

    server.close()
    await server.wait_closed()


class Recorder:
    """Replies to every request and keeps the raw bytes it received."""

    def __init__(self):
        self.requests = []
        self.replies = {}
        self.url = ""
        self.writers = []

    def reply(self, path, status=200, headers=(), body=b""):
        self.replies[path] = (status, headers, body)

    async def _serve(self, reader, writer):
        self.writers.append(writer)

        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                length = 0
                chunked = False

                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.lower() == b"content-length":
                        length = int(value)
                    elif name.lower() == b"transfer-encoding":
                        chunked = True

                body = await reader.readexactly(length)

                while chunked:
                    size = int(await reader.readline(), 16)
                    body += (await reader.readexactly(size + 2))[:-2]
                    chunked = size > 0

                self.requests.append(head + body)

                method, path = head.split(b" ", 2)[:2]
                status, headers, content = self.replies.get(
                    path.decode().partition("?")[0], (200, (), b"")
                )
                lines = [f"HTTP/1.1 {status} Reply", f"Content-Length: {len(content)}"]
                lines += [f"{name}: {value}" for name, value in headers]
                writer.write("\r\n".join(lines).encode() + b"\r\n\r\n")

                if method != b"HEAD":
                    writer.write(content)

                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


@pytest_asyncio.fixture
async def recorder():
    recorder = Recorder()
    server = await asyncio.start_server(recorder._serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    recorder.url = f"http://127.0.0.1:{port}"

    yield recorder

    server.close()

    for writer in recorder.writers:
        writer.close()

    await server.wait_closed()


@pytest_asyncio.fixture
async def http1_client(backend):
    async with Client(http_version="1.1", **backend_kwargs(backend)) as c:
        yield c
