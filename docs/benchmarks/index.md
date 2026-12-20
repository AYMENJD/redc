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

<div data-benchmark-loop="asyncio" markdown="1">

In the default asyncio run, two nextreq download trials and one 5 ms delay trial aborted (SIGABRT). One rnet download trial crashed (SIGSEGV).

</div>

## WebSocket and SSE workloads

The run used the same WSL2 loopback setup as the HTTP benchmarks. Each trial measured for two seconds after connection setup and 400 ms of warmup. Both workloads use plaintext connections.

WebSocket throughput counts complete round trips. RedC has one WebSocket row because both backends share its implementation. The SSE table ranks by CPU per event at a fixed delivery rate. Its p99 measures from the server’s timestamp just before writing each event to the client’s parsed event.

<!-- benchmark-realtime -->

## Run the benchmark

From the repository root, use CPython 3.13 and Go 1.26. The runner starts its own loopback server and writes the results to JSON.

```sh
python -m pip install --upgrade --pre --only-binary=:all: redc
python -m pip install --only-binary=:all: -r benchmark/requirements.txt
python benchmark/run.py
```

To run with uvloop on Linux or macOS, install it and choose it explicitly.

```sh
python -m pip install --only-binary=:all: uvloop==0.24.0
python benchmark/run.py --loop uvloop --output benchmark-uvloop.json
```

The RedC install command selects the newest compatible RedC wheel, including prereleases. The GitHub Actions workflow also runs the benchmark after wheel publication, with a separate summary for Linux, macOS, and Windows.

[Benchmark code and setup](https://github.com/AYMENJD/redc/tree/main/benchmark) · [GitHub Actions results](https://github.com/AYMENJD/redc/actions/workflows/benchmark.yml) · [Dependency versions](data/versions.txt)

To reproduce the published setup, use the source build, dependency versions, and CPU assignments below.

## HTTP method { #method }

- **System.** Intel Core i5-12450H on WSL2 in NAT mode, with CPython 3.13.5 and Go 1.26.0. Both loop configurations used the builds below. The uvloop run used version 0.24.0. The Go server was pinned to CPUs 2, 4, 10. Each client process was pinned to CPUs 6, 8.
- **Builds.** RedC 1.0.2b2 is a local release wheel from source revision [`4c1c840`](https://github.com/AYMENJD/redc/commit/4c1c8400f94694eaddbb601ffba669d36762ebd3), using libcurl 8.24.0, AWS-LC 5.17.0, and zlib-ng. The other clients use published packages with their own HTTP and TLS stacks.
- **Setup.** Each sample uses a fresh client process and one shared session. It establishes a connection, warms up for 400 ms, then measures for 1 second before draining requests in flight. The runner shuffles the comparison order each round.
- **Validation.** Every response is checked for status, protocol, and full body. HTTPS clients verify the benchmark CA. HTTP/2 and HTTP/3 runs require a single observed connection. The tables include clients whose tested builds support each protocol. Both RedC backends use the same async API.

The server and clients ran in the same WSL instance over `127.0.0.1`. HTTP and WebSocket workloads are closed loop. SSE uses a fixed server event rate. A narrow lead with overlapping run ranges is uncertain. Cold connections, proxies, real network latency, and other platforms can change the results.
