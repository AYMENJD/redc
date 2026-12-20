from dataclasses import dataclass


@dataclass(frozen=True)
class Workload:
    label: str
    description: str
    listener: str
    protocol: str
    workers: int
    path: str = "/tiny"
    body: bytes = b"1"

    @property
    def connections(self) -> int:
        return self.workers if self.protocol == "HTTP/1.1" else 1

    @property
    def throughput_key(self) -> str:
        return "mib_s" if self.path == "/large" else "req_s"


WORKLOADS = {
    "h1": Workload(
        "HTTP/1.1",
        "64 in flight, one-byte responses, reused plaintext connections.",
        "h1",
        "HTTP/1.1",
        64,
    ),
    "h2": Workload(
        "HTTP/2",
        "64 in flight, one-byte responses, one reused TLS connection.",
        "h2",
        "HTTP/2.0",
        64,
    ),
    "h3": Workload(
        "HTTP/3",
        "64 in flight, one-byte responses, one reused QUIC connection.",
        "h3",
        "HTTP/3.0",
        64,
    ),
    "download": Workload(
        "1 MiB downloads",
        "Eight concurrent, buffered HTTP/1.1 downloads of 1 MiB each.",
        "h1",
        "HTTP/1.1",
        8,
        "/large",
        b"x" * (1 << 20),
    ),
    "serial": Workload(
        "Serial",
        "One in flight, one-byte responses over plaintext HTTP/1.1.",
        "h1",
        "HTTP/1.1",
        1,
    ),
    "tls": Workload(
        "Serial over TLS",
        "One in flight, one-byte responses over reused HTTPS (HTTP/1.1).",
        "tls",
        "HTTP/1.1",
        1,
    ),
    "delay": Workload(
        "5 ms server delay",
        "64 in flight, one-byte HTTP/1.1 responses after a 5 ms server delay.",
        "h1",
        "HTTP/1.1",
        64,
        "/delay",
    ),
}


@dataclass(frozen=True)
class Client:
    label: str
    package: str
    module: str
    listeners: tuple[str, ...] = ("h1", "tls", "h2")


CLIENTS = {
    "redc-asyncio": Client("RedC asyncio", "redc", "redc", ("h1", "tls", "h2", "h3")),
    "redc-threaded": Client("RedC threaded", "redc", "redc", ("h1", "tls", "h2", "h3")),
    "aiohttp": Client("aiohttp", "aiohttp", "aiohttp", ("h1", "tls")),
    "httpx": Client("HTTPX", "httpx", "httpx"),
    "curl_cffi": Client(
        "curl_cffi", "curl_cffi", "curl_cffi", ("h1", "tls", "h2", "h3")
    ),
    "niquests": Client("Niquests", "niquests", "niquests", ("h1", "tls", "h2", "h3")),
    "nextreq": Client("nextreq", "nextreq", "nextreq"),
    "primp": Client("primp", "primp", "primp"),
    "pyreqwest": Client("pyreqwest", "pyreqwest", "pyreqwest.client"),
    "rnet": Client("rnet", "rnet", "rnet"),
}
