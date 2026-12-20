---
description: Reproducible async HTTP benchmarks for RedC, aiohttp, HTTPX, curl_cffi, and other Python clients.
hide:
  - navigation
---

# Benchmarks

Compare RedC with other async Python clients across pooled HTTP requests, buffered downloads, WebSocket echo, and server-sent events.

<fieldset class="benchmark-loop" hidden>
  <legend>Event loop</legend>
  <div class="benchmark-loop-options">
    <input type="radio" id="benchmark-asyncio" name="benchmark-loop" value="asyncio" checked>
    <label for="benchmark-asyncio">Default asyncio</label>
    <input type="radio" id="benchmark-uvloop" name="benchmark-loop" value="uvloop">
    <label for="benchmark-uvloop">uvloop</label>
  </div>
</fieldset>

<!-- benchmark-summary -->

## HTTP workloads { #compare-workloads }

Select a metric heading to sort. Tables show medians with throughput ranges in parentheses. CPU is client process time per completed request, including worker threads. p99 includes time spent waiting for a connection. Incomplete results are unranked.

<!-- benchmark-http -->

## WebSocket and SSE workloads

WebSocket throughput counts complete round trips. Both RedC backends share one WebSocket implementation. SSE ranks by CPU per event at a fixed delivery rate. SSE p99 measures from the server’s write timestamp to the client’s parsed event.

<!-- benchmark-realtime -->

## Run the benchmark

From the repository root, install the dependencies and run the benchmark with Python and Go available.

```sh
python -m pip install .
python -m pip install --only-binary=:all: -r benchmark/requirements.txt
python benchmark/run.py
```

To run with uvloop on Linux or macOS, install it and choose it explicitly.

```sh
python -m pip install --only-binary=:all: uvloop
python benchmark/run.py --loop uvloop --output benchmark-uvloop.json
```

[Benchmark code and setup](https://github.com/AYMENJD/redc/tree/main/benchmark) · [GitHub Actions results](https://github.com/AYMENJD/redc/actions/workflows/benchmark.yml)

## Method { #method }

Benchmarked on an Intel Core i5-12450H in WSL2 with NAT networking. The server and clients ran in the same instance over loopback.
