---
description: Fast async HTTP client for Python, powered by libcurl. HTTP/1.1, HTTP/2, HTTP/3, WebSocket and SSE in one package.
template: home.html
hide:
  - navigation
  - toc
---

<section class="hero" aria-label="RedC" markdown>
<div class="hero-text" markdown>

![Saudi Made](assets/saudi-made.svg){ .saudi-made width=338 height=113 }

# Async HTTP for Python.

RedC brings libcurl to asyncio, with connection pooling, streaming, WebSockets/SSE, and HTTP/3 with automatic fallback.

```bash
pip install redc
```

[Quickstart](getting-started/quickstart.md){ .button }
[API reference](reference.md){ .button .button-quiet }

</div>
<!-- home-samples -->
</section>

<section class="home-race" aria-label="Benchmarks" markdown>
<!-- home-race -->

[See every workload and how it was measured](benchmarks/index.md)

</section>

<section class="home-guides" aria-labelledby="build-with-redc" markdown>

## Build with RedC { #build-with-redc }

<ul class="topics" markdown="block">
<li markdown="block">

### [Two backends](guides/client.md)

Run libcurl on your event loop, or on its own thread. The async API is the same.

</li>
<li markdown="block">

### [Concurrent requests](guides/concurrency.md)

Share one connection pool and set how many requests run at once.

</li>
<li markdown="block">

### [JSON, forms and files](guides/requests.md)

Send JSON, multipart uploads, cookies, and authenticated requests.

</li>
<li markdown="block">

### [Streaming](guides/streaming.md)

Read downloads as they arrive or upload from an async source.

</li>
<li markdown="block">

### [WebSockets](guides/websockets.md)

Send and receive messages with the same client.

</li>
<li markdown="block">

### [Response timings](guides/response.md)

See DNS, connect, TLS, and first-byte times on every response.

</li>
<li markdown="block">

### [TLS control](guides/tls.md)

Set the TLS version, CA bundle, and key exchange groups.

</li>
<li markdown="block">

### [Proxies, DNS and sockets](guides/connections.md)

Route through a proxy, DNS over HTTPS, or a Unix socket.

</li>
<li markdown="block">

### [URL parsing](guides/url.md)

Parse, edit, and validate URLs with libcurl's own parser.

</li>
</ul>

</section>
