# Client

A `Client` is what you keep open. Requests made with it share connections. Turn on `persist_cookies` and they share cookies too.

```python
async with Client(
    base_url="https://api.example.com",
    headers={"Accept": "application/json"},
    timeout=(10.0, 3.0),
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
| `timeout` | `(30.0, 0.0)` | Seconds for the whole request, then a separate limit for connecting. `0` means no extra connect limit. |
| `persist_cookies` | `False` | Remember cookies for later requests on this client. |
| `ip_version` | `"any"` | `"4"` or `"6"` limits which addresses a hostname may use. |
| `backend` | `"asyncio"` | `"threaded"` runs the network work on a background thread. |
| `raise_for_status` | `False` | When `True`, a bad status raises before you see the response. |

The connection limits are 1024 total, 64 per host, and 2048 idle. If many HTTP/1.1 requests to one host spend time in `response.queue_time`, benchmark a higher `max_host_connections` for that workload. A higher limit lets the client open more sockets. The easy handle pool starts with 16 handles and retains up to 512.

`read_buffer_size` is the receive buffer size requested from libcurl. The default is 16 KiB and the value must be greater than 1024. Benchmark a larger buffer if you frequently download large bodies. Libcurl 8.7 and later share one transfer buffer across the connections in a client.

## Per request

The same names work on `get`, `post`, and the other methods. `None` uses the client value. That covers `http_version`, `tls_version`, `tls_version_max`, `tls_groups`, `interface`, `unix_socket`, `ip_version`, `no_proxy`, `keep_alive`, and `timeout`.

An empty string is a real override. `interface=""` does not pick a local address. `unix_socket=""` uses a normal connection. `no_proxy=""` sends every host through the proxy. `tls_groups=""` sends no list for that request, even when the client has one.

## asyncio or threaded

`"asyncio"` is the default and uses the event loop's socket readiness callbacks. On Windows, the default `ProactorEventLoop` requires `Client(backend="threaded")`. A Windows selector loop supports either backend. `"threaded"` moves the network work onto a background thread and uses the same request API.
