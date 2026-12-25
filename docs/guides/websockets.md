---
description: Open a WebSocket, send and receive messages, and control the maximum message size.
---

# WebSockets

Pass an absolute `ws://` or `wss://` URL to `Client.websocket()`. Both the client and the socket close when their context managers exit.

```python
import asyncio

from redc import Client


async def echo(url: str) -> None:
    async with Client() as client:
        async with client.websocket(url) as socket:
            await socket.send("hello")
            print(await asyncio.wait_for(socket.recv(), timeout=10))
```

Use `async for` to read messages until the peer closes the connection:

```python
async with client.websocket(url) as socket:
    async for message in socket:
        print(message)
```

`send()` accepts text or bytes. `recv()` returns an assembled message as `str` or `bytes`, or `None` after a peer close frame. `max_message_bytes` limits messages in both directions.

The connection uses a dedicated libcurl HTTP/1.1 upgrade and inherits the client's headers, `auth`, proxy, `verify`, CA bundle, client certificate, public-key pinning, OCSP stapling requirement, TLS version range, TLS groups, network interface, Unix socket, IP version, DNS settings, netrc file, and default timeout.

Set `client.websocket(url, timeout=10)` to give the handshake ten seconds. To limit how long you wait for a message, wrap `socket.recv()` with `asyncio.wait_for()` as shown above.

See [Examples](../examples.md) for the full echo script and the [WebSocket API](../reference/streaming.md#redc.WebSocket) for the available methods.
