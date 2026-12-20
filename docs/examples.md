---
description: Runnable RedC Python scripts for requests, streaming, WebSockets, and connection diagnostics.
---

# Examples

Install RedC and run the [example scripts](https://github.com/AYMENJD/redc/tree/main/examples) from the repository root. Each script provides `--help` and accepts the endpoint to use.

| Example | Script | What you need |
| --- | --- | --- |
| Requests and JSON | [`requests.py`](https://github.com/AYMENJD/redc/blob/main/examples/requests.py) | An httpbin-compatible origin with `/get` and `/post` |
| Concurrent requests | [`concurrent_requests.py`](https://github.com/AYMENJD/redc/blob/main/examples/concurrent_requests.py) | One or more URLs |
| Stream a download | [`stream_response.py`](https://github.com/AYMENJD/redc/blob/main/examples/stream_response.py) | A URL that serves a body |
| Async file upload | [`async_upload.py`](https://github.com/AYMENJD/redc/blob/main/examples/async_upload.py) | A local file and a URL accepting a chunked HTTP/1.1 PUT |
| Repeated multipart fields | [`multipart.py`](https://github.com/AYMENJD/redc/blob/main/examples/multipart.py) | Two local files and a URL accepting a multipart POST |
| Server-sent events | [`sse.py`](https://github.com/AYMENJD/redc/blob/main/examples/sse.py) | An endpoint serving `text/event-stream` |
| WebSocket echo | [`websocket.py`](https://github.com/AYMENJD/redc/blob/main/examples/websocket.py) | A `ws://` or `wss://` echo endpoint |
| Connection diagnostics | [`connection_info.py`](https://github.com/AYMENJD/redc/blob/main/examples/connection_info.py) | An HTTP endpoint |
| Parse and modify a URL | [`url.py`](https://github.com/AYMENJD/redc/blob/main/examples/url.py) | Any URL string |

## Try a download

```bash
python examples/stream_response.py https://example.com/
```

The script counts bytes as they arrive and prints any trailers when the stream finishes.

See the [example commands](https://github.com/AYMENJD/redc/tree/main/examples#examples) for the rest of the scripts, or start with [Quickstart](getting-started/quickstart.md) for a standalone request.
