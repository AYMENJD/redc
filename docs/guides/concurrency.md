---
description: Bound concurrent requests, share a connection pool, and diagnose time spent waiting for a connection.
---

# Make concurrent requests

Run requests through one `Client` so they can reuse the same connection pool. Use `asyncio.gather()` for a batch and a semaphore to cap how many requests are in flight.

```python
import asyncio

from redc import Client


async def fetch_all(urls: list[str]) -> list[int]:
    limit = asyncio.Semaphore(16)

    async with Client(raise_for_status=True) as client:

        async def fetch(url: str) -> int:
            async with limit:
                response = await client.get(url)
                return response.status_code

        tasks = [asyncio.create_task(fetch(url)) for url in urls]

        try:
            return await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()

            await asyncio.gather(*tasks, return_exceptions=True)
```

For an unbounded input stream, feed a fixed number of workers from a queue. See the [runnable concurrency example](../examples.md) for a command-line version.

## Inspect the connection pool

HTTP/1.1 connections each carry one active request. HTTP/2 and HTTP/3 can carry multiple requests on a connection. Check `response.http_version` to see what was negotiated.

`response.queue_time` reports time waiting for a connection inside libcurl, in seconds. It excludes time spent waiting on your semaphore. Inspect it alongside `response.connection_id` and `response.new_connections` to see if requests are queuing or reusing a connection.

See [client limits](client.md#connection-and-buffer-limits) for the defaults and [benchmarks](../benchmarks/index.md) for how the backends compared across protocols.
