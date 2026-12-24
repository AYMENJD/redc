<div align="center">

<a href="https://red-c.pages.dev/">
  <img src="https://raw.githubusercontent.com/AYMENJD/redc/refs/heads/main/docs/assets/redc-logo.svg" alt="RedC" width="340">
</a>

**RedC** is one of the fastest async HTTP clients for Python, powered by **libcurl**.

[![PyPI version](https://img.shields.io/pypi/v/redc?style=flat&logo=pypi&logoColor=d02e2c&color=d02e2c&labelColor=292d35)](https://pypi.org/project/RedC)
[![Python versions](https://img.shields.io/pypi/pyversions/redc?style=flat&logo=python&logoColor=ffd343&label=Python&labelColor=292d35&color=356b9a)](https://pypi.org/project/RedC)
[![Downloads](https://img.shields.io/pepy/dt/RedC?style=flat&labelColor=292d35&color=d02e2c&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCIgcm9sZT0iaW1nIj48dGl0bGU%2BUmVkQzwvdGl0bGU%2BPHJlY3QgeD0iNCIgeT0iNCIgd2lkdGg9IjU2IiBoZWlnaHQ9IjU2IiByeD0iMTQiIGZpbGw9IiNkMDJlMmMiLz48cGF0aCBmaWxsPSIjZmZmIiB0cmFuc2Zvcm09InRyYW5zbGF0ZSgtMzQuNDA4MjkxIDIuMTc1NDM5KSBzY2FsZSgwLjI0ODUzOCkiIGQ9Ik0yMTQuNjY3IDYyLjkzM3YxMS4zMzRsMjggLjI2NmMzMC45MzMuMjY3IDM0IC45MzQgMzguNjY2IDguOCAzLjQ2NyA1LjczNCAzLjQ2NyAxNi4xMzQgMCAyMS44NjctNC4xMzMgNi45MzMtOS40NjYgOC45MzMtMjUuNiA5LjQ2N2wtMTQuNC41MzNWODYuOTMzaC0yNi42NjZ2NDkuMzM0YzAgMjcuMDY2LS4xMzQgNDkuNzMzLS4yNjcgNTAuMjY2LS4yNjcuNjY3IDUuNzMzIDEuMiAxMy4zMzMgMS40NjdsMTMuNi40di01Mi4xMzNoOC40YzggMCA4LjQuMTMzIDEwLjkzNCA0LjI2NiAxLjMzMyAyLjQgOC40IDE0LjEzNCAxNS43MzMgMjZsMTMuMzMzIDIxLjczNEgzMDQuOGM5LjQ2NyAwIDE1LjItLjUzNCAxNS4yLTEuMzM0cy04LjEzMy0xMy40NjYtMTgtMjguMjY2QzI5MiAxNDQgMjg0LjEzMyAxMzEuNzMzIDI4NC4yNjcgMTMxLjZjLjI2Ni0uMTMzIDMuMDY2LTEuNiA2LjQtMy4yQzMxOC40IDExNC40IDMxOS4yIDcyLjEzMyAyOTIgNTcuNzMzYy03LjYtNC0xOC44LTUuMzMzLTQ4LjkzMy01LjczM2wtMjguNC0uNHoiLz48L3N2Zz4%3D)](https://pypi.org/project/RedC)
[![Documentation](https://img.shields.io/badge/Documentation-292d35?style=flat)](https://red-c.pages.dev)
[![Support with TON](https://img.shields.io/badge/Support%20with-TON-3b5265?style=flat&logo=ton&logoColor=9cdbfa&labelColor=292d35)](https://cupofton.pages.dev/donate?a=UQCeySURtYxvqF2jNXlsFrXuTEqPjJhGx8uoev6tUbD_HELL&n=AYMEN&t=5&c=You+deserve+a+Cup+of+TON+for+RedC%2521)

</div>

## Features

- **HTTP/1.1, HTTP/2 & HTTP/3 powered by libcurl**
- **Asyncio and threaded backends with connection pooling**
- **Async uploads and downloads**
- **WebSockets and server-sent events (SSE)**
- **JSON, multipart, cookies, and authentication**
- **TLS verification with [trustifi](https://github.com/AYMENJD/trustifi), custom CAs, client certificates, and public-key pinning**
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
        async with client.sse("https://httpcan.org/sse/5", read_timeout=30) as events:
            async for event in events:
                print(event)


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
