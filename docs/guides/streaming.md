---
description: Download and upload large bodies in chunks, track progress, and read server-sent events as they arrive.
---

# Streaming

A buffered response holds up to 16 MiB. Use `Client.stream()` to consume a body incrementally, `AsyncBody` to send data from an async producer, and `Client.sse()` for an event stream.

## Async iteration

Read a response while its body is still arriving:

```python
async with client.stream("GET", url) as response:
    response.raise_for_status()

    total = 0
    async for chunk in response.iter_bytes():
        total += len(chunk)

    print(total, response.trailers)
```

Use `iter_lines()` for text that arrives line by line, such as newline-delimited JSON, and `read()` to load the rest of the body:

```python
async with client.stream("GET", "/logs") as response:
    async for line in response.iter_lines():
        print(json.loads(line))
```

`iter_lines()` decodes with the charset the response declares, or UTF-8. A line over 1 MiB raises `ValueError`. Set `max_line_bytes` to change that limit.

The body has a single consumer. RedC pauses delivery when queued data reaches `max_buffer_bytes`, with room for at least one libcurl callback block. Libcurl may hold its own pending data. Exiting the context before the body finishes cancels the transfer. Final metadata is available as `response.completed_response` after the iterator is exhausted.

Use `timeout=30` to set a 30-second deadline for the whole stream, or `timeout=(None, 5)` to cap connection setup at five seconds and leave the stream open without a total deadline.

## Download callbacks

A `StreamCallback` runs a synchronous function as each chunk arrives.

```python
from redc import StreamCallback


def on_chunk(data: bytes, size: int) -> None:
    print(f"Received {size} bytes")


response = await client.get(url, stream_callback=StreamCallback(on_chunk))
response.raise_for_status()
```

The callback takes `(data, size)`. With a callback, `response.content` is empty. Raising from the callback aborts the transfer.

## Progress

`ProgressCallback` reports byte counts. It is also synchronous, and it takes four integers: download total, download so far, upload total, upload so far.

```python
from redc import ProgressCallback

def on_progress(dltotal: int, dlnow: int, ultotal: int, ulnow: int) -> None:
    if dltotal:
        print(dlnow, dltotal)

await client.get(url, progress_callback=ProgressCallback(on_progress))
```

`dltotal` and `ultotal` stay `0` until the size is known.

`verbose=True` stores the debug log on `response.verbose`. It is not a second copy of the body.

## Async uploads

```python
from redc import AsyncBody

response = await client.put(url, data=AsyncBody(produce_chunks()))
```

The producer yields bytes and runs on the calling event loop. Pass `length=` when the exact size is known. An unknown-size upload uses chunked transfer encoding over HTTP/1.1. The body is one-shot. A redirect or authentication retry that requires libcurl to rewind the body can fail with a rewind error.

For bulk uploads, start with reads of up to 64 KiB to reduce Python callback overhead. Here, `source` is an async byte reader whose `read(n)` returns up to `n` bytes, or empty bytes at EOF:

```python
async def produce_chunks(source):
    while chunk := await source.read(64 * 1024):
        yield chunk


response = await client.put(url, data=AsyncBody(produce_chunks(source)))
```

When data arrives gradually, yield available bytes promptly. Do not wait to fill a 64 KiB chunk: combining small chunks can delay their delivery. RedC does not combine producer chunks automatically.

`max_buffer_bytes` defaults to 256 KiB and controls when the producer pauses. It is a threshold, not a hard memory limit: an entire producer chunk can be queued even if it exceeds the remaining space. Choose producer chunk sizes as well as the buffer threshold when sizing memory usage.

## Server-sent events

```python
async with client.sse(url, read_timeout=60) as events:
    async for event in events:
        print(event.event, event.id, event.data)
```

The client checks the response media type and parses UTF-8 events. `event.json()` parses JSON data when applicable. `read_timeout` measures time waiting for body bytes, so heartbeat comments also keep the stream alive. The default SSE request has no total deadline. Set `timeout=30` to give the entire event stream a 30-second deadline. Each context opens one connection, with reconnection left to the caller.

See [Examples](../examples.md) for complete scripts and the [API reference](../reference/streaming.md) for the streaming types.
