---
description: Retry failed requests, share one RedC client in FastAPI, and test code that makes requests.
---

# Recipes

## Retry a request

RedC sends each request once. This helper tries again when the connection fails or the server is busy, and waits longer after each attempt:

```python
import asyncio
import random

from redc import Client, Response

RETRY = {-1, 429, 502, 503, 504}  # -1 is a failed transfer


async def get_with_retries(client: Client, url: str, attempts: int = 4) -> Response:
    for attempt in range(attempts):
        response = await client.get(url)

        if response.status_code not in RETRY or attempt == attempts - 1:
            break

        await asyncio.sleep(2**attempt * random.uniform(0.25, 0.5))

    return response
```

The client must not have `raise_for_status=True`, which raises before the helper sees the status. Retry only requests that are safe to repeat. A failed `POST` may already have reached the server.

## Share one client in FastAPI

Open the client when the application starts, so every request reuses its connections:

```python
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from redc import Client


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with Client(base_url="https://api.example.com") as client:
        app.state.client = client
        yield


app = FastAPI(lifespan=lifespan)


@app.get("/items/{item_id}")
async def read_item(item_id: int, request: Request):
    response = await request.app.state.client.get(f"/items/{item_id}")
    response.raise_for_status()

    return response.json()
```

Do not create the client at module level. It belongs to the event loop that is running when you create it, and there is none yet at import time.

## Test code that makes requests

RedC has no mock transport. Start a small server in the test and point `base_url` at it, which also covers the headers and body you send:

```python
import asyncio

from redc import Client


async def reply(reader, writer):
    await reader.readuntil(b"\r\n\r\n")
    body = b'{"name": "widget"}'
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
    await writer.drain()
    writer.close()


async def test_reads_the_name():
    async with await asyncio.start_server(reply, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(base_url=f"http://127.0.0.1:{port}") as client:
            response = await client.get("/items/1")

    assert response.json()["name"] == "widget"
```

## Save a download to a file

```python
async with client.stream("GET", url) as response:
    response.raise_for_status()

    with open("archive.zip", "wb") as file:
        async for chunk in response.iter_bytes():
            file.write(chunk)
```
