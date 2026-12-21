<div align="center">

<a href="https://red-c.pages.dev/">
  <img src="https://raw.githubusercontent.com/AYMENJD/redc/refs/heads/main/docs/assets/redc-logo.svg" alt="RedC" width="340">
</a>

**RedC** is one of the fastest async HTTP clients for Python, powered by **libcurl**.

[![PyPI version](https://img.shields.io/pypi/v/redc?style=flat&logo=curl&logoColor=red&color=red)](https://pypi.org/project/RedC)
[![Curl version](https://img.shields.io/badge/Curl-v8.24.0-red?logo=curl)](https://curl.se/ch/8.22.0.html)
[![Build status](https://img.shields.io/github/actions/workflow/status/AYMENJD/redc/build_wheels.yml?label=CI+wheels&logo=github)](https://github.com/AYMENJD/redc/actions)
[![Python versions](https://img.shields.io/pypi/pyversions/redc?style=flat&logo=python)](https://www.python.org)
[![Documentation](https://img.shields.io/badge/Documentation-red?style=flat)](https://red-c.pages.dev)
[![Downloads](https://img.shields.io/pepy/dt/RedC?style=flat&logo=pypi)](https://pypi.org/project/RedC)
[![Support with TON](https://img.shields.io/badge/Support%20with-TON-0098EA?style=for-the-badge&logo=ton)](https://cupofton.pages.dev/donate?a=UQCeySURtYxvqF2jNXlsFrXuTEqPjJhGx8uoev6tUbD_HELL&n=AYMEN&t=5&c=You+deserve+a+Cup+of+TON+for+RedC%2521)

</div>

## Features

- **HTTP/1.1, HTTP/2 & HTTP/3 powered by libcurl**
- **Asyncio and threaded backends with connection pooling**
- **Async uploads and downloads**
- **WebSockets and server-sent events (SSE)**
- **JSON, multipart, cookies, and authentication**
- **TLS verification with [trustifi](https://github.com/AYMENJD/trustifi), custom CAs, and public-key pinning**
- **Proxies, DNS over HTTPS, and Unix sockets**

See [examples](examples/README.md) and [documentation](https://red-c.pages.dev) for usage.

## Installation

You can install RedC via pip:

```bash
pip install redc
```

## Quick Start

### HTTP example

```python
import asyncio

from redc import Client


async def main() -> None:
    # "threaded" runs libcurl on a background thread.
    # "asyncio" runs libcurl on the event loop. Requests are awaitable in both modes.
    async with Client(backend="threaded") as client:
        response = await client.get("https://jsonplaceholder.typicode.com/posts/1")
        response.raise_for_status()
        print(response.json()["title"])


asyncio.run(main())
```

### WebSocket example

```python
import asyncio

from redc import Client


async def main() -> None:
    async with Client(backend="threaded") as client:
        async with client.websocket("wss://ws.postman-echo.com/raw") as socket:
            await socket.send("Hello, RedC!")
            print(await asyncio.wait_for(socket.recv(), timeout=10))


asyncio.run(main())
```

### SSE example

```python
import asyncio

from redc import Client


async def main() -> None:
    async with Client(backend="threaded") as client:
        async with client.sse("https://httpcan.org/sse/5", read_timeout=10) as events:
            event = await anext(events)
            print(event.json()["message"])


asyncio.run(main())
```

## URL Utilities

RedC includes a high-performance URL parser powered by libcurl.

```python
from redc import CurlURL

u = CurlURL("https://user:pass@example.com:8080/path?q=1#frag")

print(u.host)   # example.com
print(u.port)   # 8080
print(u.path)   # /path

u.query = None
u["port"] = 443

print(str(u))
# https://user:pass@example.com:443/path#frag
```

Validate URLs:

```python
from redc import CurlURL

print(CurlURL.is_valid_url("https://example.com"))  # True
print(CurlURL.is_valid_url("::::invalid::::"))      # False
```

## License

MIT [LICENSE](https://github.com/AYMENJD/redc/blob/main/LICENSE)
