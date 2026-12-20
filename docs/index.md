---
description: Async HTTP for Python, powered by libcurl. Make a request, stream a response, or compare both backends.
hide:
  - navigation
  - toc
---

<section class="home-hero" aria-label="RedC" markdown>
<div class="hero-content" markdown>

<div class="hero-brand" aria-hidden="true">
  <img class="hero-brand__symbol" src="assets/redc-icon.svg" alt="" width="64" height="64">
  <img class="hero-brand__wordmark" src="assets/redc-logo.svg" alt="" width="454" height="146">
</div>

# Async HTTP<br>for Python.

RedC brings libcurl to asyncio, with connection pooling, streaming, WebSockets/SSE, and HTTP/3 with automatic fallback.

```bash
pip install redc
```

<div class="hero-actions" markdown>
[Quickstart](getting-started/quickstart.md){ .md-button .md-button--primary }
[View benchmarks](benchmarks/index.md){ .md-button }
</div>

</div>
<div class="hero-code" markdown>

```python title="example.py"
--8<-- "docs/snippets/first-request.py"
```

</div>
</section>

<section class="home-guides" aria-labelledby="build-with-redc" markdown>

## Build with RedC { #build-with-redc }

<ul class="link-grid" markdown="block">
<li markdown="block">

### [Make concurrent requests](guides/concurrency.md)

Reuse one client and set how many requests run at once.

</li>
<li markdown="block">

### [Stream a body](guides/streaming.md)

Read downloads as they arrive or upload from an async source.

</li>
<li markdown="block">

### [Open a WebSocket](guides/websockets.md)

Send and receive messages with the same client.

</li>
<li markdown="block">

### [Read the API reference](reference.md)

Look up client options, response fields, and exceptions.

</li>
</ul>

</section>
