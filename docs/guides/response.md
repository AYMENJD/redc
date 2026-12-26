---
description: Read the body as bytes, text, or JSON, and see the HTTP version, the timings, and whether the connection was reused.
---

# Response

A finished transfer is a `Response`. The body is `content` (`bytes`), `text` (decoded), or `json()`.

```python
response = await client.get("/get")
if response:
    payload = response.json()
```

`status_code` is `-1` when the request never got an HTTP response. `curl_code` and `curl_error_message` say why. `reason` is the usual phrase for the status (`"OK"`, `"Not Found"`).

`url` is the final URL after redirects. `http_version` is the version that was used (`"1.1"`, `"2"`, `"3"`), which can be lower than the one you asked for. `redirect_count` is the number of redirects that were followed, and `history` has the status and headers of each one. Without a redirect, `history` has one entry for the response itself. `cookies` has the `Set-Cookie` values of the redirects and the final response. The last write wins for a repeated name.

`headers` ignores the case of names. A repeated header is joined with `, `, except those that cannot be joined, such as `Set-Cookie`, which become a list.

`trailers` are headers the server sent after the body, which some servers use for a checksum computed while streaming. It is a `Headers` object like `headers`. Most responses have none, so it is empty. It is `None` when there was no HTTP response.

## Body and encoding

A buffered body is capped at 16 MiB. Use [async iteration or a stream callback](streaming.md) for larger bodies. An oversized buffered body aborts the transfer, and `raise_for_status()` raises `FilesizeExceededError`.

`response.text` uses the declared `Content-Type` charset when present and UTF-8 otherwise. Use `response.charset` to inspect it or `response.decode(encoding)` to choose a different encoding. Unknown encodings and invalid encoded content raise Python decoding errors. So do encodings that only Python has, such as `punycode`.

## Where it connected

| Field | Meaning |
| --- | --- |
| `primary_ip`, `primary_port` | The address the request connected to. |
| `local_ip`, `local_port` | The local side of that socket. |

On a failed transfer these are empty strings and `0`.

## Time

Each time starts when the request starts, except `tls_time`, which is only the handshake.

| Field | What it counts |
| --- | --- |
| `dns_time` | Through name lookup. |
| `connect_time` | Through the TCP connect. |
| `tls_time` | The TLS handshake alone. |
| `first_byte_time` | Until the first response byte. Includes DNS, connect, and TLS. |
| `redirect_time` | Redirects before the final transfer. `0` when there were none. |
| `elapsed` | The whole transfer. |

Each has a `_us` form in microseconds (`first_byte_time_us`, `elapsed_us`). The name without `_us` is seconds.

`download_size` and `upload_size` are bytes. `download_speed` and `upload_speed` are bytes per second.

## Connection reuse

Every response includes `new_connections`, `connection_id`, and `queue_time_us`. `new_connections` counts successful new connections made during the transfer; `0` can indicate connection reuse. `connection_id` identifies the final connection within the client's pool, or is `-1` when unavailable. IDs from different clients cannot be compared. `queue_time_us` reports libcurl's time waiting for a connection, with `queue_time` giving the same value in seconds. When libcurl has no connection count or queue time to report, those values are `0`. These fields are available on failed transfers too, when libcurl supplies them.

```python
response = await client.get(url)
print(response.new_connections, response.connection_id, response.queue_time_us)
```

See the [`Response` API](../reference/response.md#redc.Response) for all fields.
