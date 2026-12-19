# Streaming

A body kept on the response is limited to 16 MiB. For anything larger, pass a `StreamCallback`. The function must be a normal function, not `async`. It is called as each piece arrives.

```python
from redc import Client, StreamCallback

def on_chunk(data: bytes, size: int) -> None:
    out.write(data)

async with Client() as client:
    await client.get(
        "https://example.com/large.bin",
        stream_callback=StreamCallback(on_chunk),
    )
```

The callback takes `(data, size)`. It cannot be a coroutine. While it runs, the body is not stored. `response.content` is empty. Raising from the callback aborts the transfer.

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

## Async iteration

Use an async context manager to read the response before its body has finished:

```python
async with client.stream("GET", url) as response:
    response.raise_for_status()
    async for chunk in response.iter_bytes():
        await consume(chunk)
    print(response.trailers)
```

The body has a single consumer. RedC pauses delivery when the queued data reaches the configured `max_buffer_bytes` threshold, with room for at least one libcurl callback block. Libcurl may also hold its own pending data. Closing the context before the body finishes cancels the transfer. Final metadata is available as `response.completed_response` after the iterator is exhausted. Use `timeout=(None, connect_timeout)` to run a stream without a total deadline.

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

The client checks the response media type and parses UTF-8 events. `event.json()` parses JSON data when applicable. `read_timeout` measures time waiting for body bytes, so heartbeat comments also keep the stream alive. The default SSE request has no total deadline. Each context opens one connection, with reconnection left to the caller.
