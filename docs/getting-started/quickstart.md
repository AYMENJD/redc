---
description: Install RedC, make an async request, and reuse the same client for subsequent requests.
---

# Quickstart

RedC requires Python 3.10 or newer.

```bash
pip install redc
```

## Make a request

Save this as `example.py` and run `python example.py`.

```python title="example.py"
--8<-- "docs/snippets/first-request.py"
```

On Windows, the default asyncio event loop requires `Client(backend="threaded")`. Both backends use the same async request API. See [choosing a backend](../guides/client.md#asyncio-or-threaded).

## Reuse the client

Keep one `Client` open across related requests so they can share its connection pool. The `async with` block closes the client when the work finishes.

```python
async with Client(base_url="https://jsonplaceholder.typicode.com") as client:
    post = await client.get("/posts/1")
    post.raise_for_status()
    print(post.json()["title"])

    created = await client.post(
        "/posts",
        json={"title": "hello", "body": "from RedC", "userId": 1},
    )
    created.raise_for_status()
    print(created.status_code)
```

`base_url` resolves relative paths. A full URL takes precedence. `raise_for_status()` raises an `HTTPError` for HTTP errors and a `CurlError` for failed transfers.

Next, [make concurrent requests](../guides/concurrency.md), [stream a response](../guides/streaming.md), or [browse runnable examples](../examples.md).
