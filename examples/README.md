# Examples

Install RedC, then run these scripts from the repository root. Each script accepts its endpoint as an argument; use `--help` to see the options.

| Example | Run | Endpoint requirements |
| --- | --- | --- |
| [Requests and JSON](requests.py) | `python examples/requests.py http://localhost:8000` | An httpbin-compatible server with `/get` and `/post`. |
| [Concurrent requests](concurrent_requests.py) | `python examples/concurrent_requests.py http://localhost:8000/get http://localhost:8000/headers --concurrency 2` | URLs serving buffered responses up to 16 MiB each. |
| [Response streaming](stream_response.py) | `python examples/stream_response.py http://localhost:8000/stream-bytes/1048576` | A response body to consume incrementally. |
| [Async upload](async_upload.py) | `python examples/async_upload.py http://localhost:8000/put payload.bin` | A local file and an endpoint accepting chunked HTTP/1.1 PUT uploads. |
| [Repeated multipart fields](multipart.py) | `python examples/multipart.py http://localhost:8000/post first.txt second.txt` | Two local files and an endpoint accepting multipart POST uploads. |
| [Server-sent events](sse.py) | `python examples/sse.py http://localhost:8000/events --limit 5` | An SSE endpoint serving `text/event-stream`; this is not a standard httpbin route. |
| [WebSocket echo](websocket.py) | `python examples/websocket.py ws://localhost:8000/echo --message hello` | A WebSocket echo endpoint; this is not a standard httpbin route. |
| [Connection diagnostics](connection_info.py) | `python examples/connection_info.py http://localhost:8000/get` | An HTTP endpoint; connection reuse also depends on the server. |
| [URL utilities](url.py) | `python examples/url.py 'https://example.com/path?q=1#section'` | No server or network connection needed. |

The URLs above describe the servers to supply; these scripts do not start servers. HTTP examples also accept HTTPS endpoints, and the WebSocket example accepts WSS. TLS verification uses trustifi by default.

The async upload example reads files in a thread so file reads do not block the event loop. It demonstrates `AsyncBody`; thread dispatch has overhead. For an existing async data source, yield its bytes directly. Reads of up to 64 KiB are a starting point for bulk uploads, not a requirement: deliver smaller chunks promptly when data arrives gradually.

Keep a client open across related requests to reuse its connection pool. The examples use context managers to release clients, streams, sockets, and files on exit. Larger responses should use streaming rather than the buffered request example.
