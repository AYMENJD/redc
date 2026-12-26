---
description: Set the base URL, headers, timeouts, and connection limits of a RedC client, and choose between the asyncio and threaded backends.
---

# Client

A `Client` is what you keep open. Requests made with it share connections. Turn on `persist_cookies` and they share cookies too.

```python
async with Client(
    base_url="https://api.example.com",
    headers={"Accept": "application/json"},
    timeout=10,
) as client:
    await client.get("/v1/items")
```

## Defaults

| Argument | Default | What it does |
| --- | --- | --- |
| `http_version` | `"3"` | Try HTTP/3, then fall back to what the server supports. |
| `tls_version` | `"default"` | TLS 1.2 or newer. |
| `tls_groups` | `None` | Send no list. Connections use the post-quantum group `X25519MLKEM768` when the server has it, and a classical curve such as `X25519` when it does not. A value replaces that choice, see [TLS](tls.md). |
| `keep_alive` | `True` | Reuse the connection. `False` closes it when the response arrives. |
| `timeout` | `30` | Total transfer deadline in seconds. |
| `persist_cookies` | `False` | Remember cookies for later requests on this client. |
| `auth` | `None` | Credentials for every request, whatever its host. |
| `proxy_url` | `None` | Proxy for every request. |
| `verify` | `True` | Check the certificate and hostname of the server. |
| `client_cert` | `None` | Certificate the client shows to servers that ask for one, see [TLS](tls.md#client-certificates). |
| `ip_version` | `"any"` | `"4"` or `"6"` limits which addresses a hostname may use. |
| `backend` | `"asyncio"` | `"threaded"` runs the network work on a background thread. |
| `raise_for_status` | `False` | When `True`, a bad status raises before you see the response. |

An option with the wrong type raises `TypeError`, and one with an invalid value raises `ValueError`, before anything is sent.

Create the client inside a running event loop, such as in an `async def`. It belongs to that loop.

## Connection and buffer limits

The connection limits are 1024 total, 64 per host, and 2048 idle. If many HTTP/1.1 requests to one host spend time in `response.queue_time`, benchmark a higher `max_host_connections` for that workload. A higher limit lets the client open more sockets. The easy handle pool starts with 16 handles and retains up to 512.

`read_buffer_size` is the receive buffer size requested from libcurl. The default is 256 KiB, which suits large downloads, and the value must be greater than 1024. Libcurl 8.7 and later share one transfer buffer across the connections in a client, so the size does not grow with the number of connections.

## Per request

The same names work on `get`, `post`, and the other methods. `None` uses the client value. That covers `http_version`, `tls_version`, `tls_version_max`, `tls_groups`, `interface`, `unix_socket`, `ip_version`, `no_proxy`, `proxy_url`, `auth`, `verify`, `keep_alive`, and `timeout`.

Use `client.get(url, timeout=5)` to give one transfer a five-second deadline. Use `timeout=(5, 2)` to also cap connection setup at two seconds.

An empty string is a real override. `interface=""` does not pick a local address. `unix_socket=""` uses a normal connection. `no_proxy=""` sends every host through the proxy. `tls_groups=""` sends no list for that request, even when the client has one. `proxy_url=""` skips the proxy of the client, and `auth=""` sends no credentials.

## asyncio or threaded

| Backend | Where it runs | Event loops |
| --- | --- | --- |
| `"asyncio"` (default) | Socket callbacks run on the asyncio event loop. | Loops with `add_reader()` and `add_writer()`, including the Windows selector loop. |
| `"threaded"` | Network work runs on a background thread. You still `await` requests. | Both Windows Proactor and selector loops, and the default loops on Linux and macOS. |

On Windows, the default `ProactorEventLoop` requires `Client(backend="threaded")`. If either backend works for your application, use the [benchmark results](../benchmarks/index.md) to choose what to test under your workload.
