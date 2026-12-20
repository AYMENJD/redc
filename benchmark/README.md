# Async HTTP, WebSocket, and SSE benchmarks

Compare RedC with other async Python clients. The runner builds and starts its own loopback server and writes the raw samples, package versions, and run settings to JSON.

## Run it

From the repository root, use CPython 3.13 and Go 1.26. A Go installation with automatic toolchain selection can download the required version. The full matrix needs wheels for all comparison clients on your platform.

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade --pre --only-binary=:all: redc
python -m pip install --only-binary=:all: -r benchmark/requirements.txt
python benchmark/run.py
```

The setup selects the newest compatible RedC wheel on PyPI, including prereleases. To repeat a run with a specific release, use the RedC version saved in `benchmark-results.json`. To test a build from your checkout, install its wheel in the same environment and pass its source revision with `--redc-revision`. On Windows, activate with `.venv\Scripts\Activate.ps1` in PowerShell.

The default runs five rounds and writes `benchmark-results.json`. For a quick check of the installation, run a single short HTTP/1.1 comparison.

```sh
python benchmark/run.py --clients redc-asyncio aiohttp --scenarios h1 \
  --rounds 1 --warmup 0.1 --duration 0.2 --output smoke.json
```

To use uvloop on Linux or macOS, install it and pass `--loop uvloop`. The results record the selected event loop and dependency versions.

```sh
python -m pip install --only-binary=:all: uvloop==0.24.0
python benchmark/run.py --loop uvloop --output benchmark-uvloop.json
```

See `python benchmark/run.py --help` for client and workload filters. On Linux, you can pin the server and client to disjoint sets of CPUs. Choose numbers from your machine and avoid sharing physical cores between the processes if possible.

```sh
python benchmark/run.py --server-cpus 2,4,10 --client-cpus 6,8 --output pinned.json
python benchmark/report.py pinned.json --tabs
```

To run the WebSocket and SSE workloads on their own with two seconds per measurement:

```sh
python benchmark/run.py --scenarios websocket-serial websocket sse \
  --duration 2 --output realtime.json
```

## Run in GitHub Actions

The [Benchmark workflow](https://github.com/AYMENJD/redc/actions/workflows/benchmark.yml) starts after a successful **Build and Publish Wheels** run. To run it on demand, select **Run workflow** and optionally set `redc_version` to a published version. The workflow resolves RedC once and installs that version from PyPI on Linux x64, macOS arm64, and Windows x64.

Linux and macOS run both asyncio and uvloop. Windows runs asyncio. Each job publishes its tables, raw samples, and pip's wheel installation report. Incomplete runs keep any results they collected and fail the corresponding job. Compare clients within a job because the hosted runners use different hardware.

## HTTP workloads

| Workload | Requests in flight | Response |
| --- | ---: | --- |
| `h1` | 64 | HTTP/1.1, one byte |
| `h2` | 64 | HTTP/2 over one TLS connection, one byte |
| `h3` | 64 | HTTP/3 over one QUIC connection, one byte |
| `download` | 8 | HTTP/1.1, 1 MiB buffered body |
| `serial` | 1 | HTTP/1.1, one byte |
| `tls` | 1 | HTTP/1.1 over TLS, one byte |
| `delay` | 64 | HTTP/1.1, one byte after a 5 ms server delay |

- Each sample starts a fresh client process with one shared session. All clients use the same asyncio loop, with the selector loop on Windows for socket readiness callbacks. A probe establishes the connection, then the workload warms up for 400 ms before a one-second measurement by default. The runner shuffles the client and workload order each round using a recorded seed.
- One coroutine per in-flight slot issues the next GET after it consumes and validates the previous response. Requests use the same Accept, Accept-Encoding, and User-Agent headers. The server serves uncompressed data. The benchmark supplies an ephemeral CA for TLS and strips proxy environment variables.
- Pool limits are set through the public API where available. The server reports its HTTP protocol and peer address in each response. The worker checks the status, protocol, and full body, and requires one observed connection in the HTTP/2 and HTTP/3 samples. The JSON also records observed HTTP/1.1 connection counts.
- Throughput includes completion of requests already in flight at the measurement deadline. CPU includes the client's worker threads and harness checks. p99 is the nearest-rank percentile of time from issuing a request to receiving its full body, including client-side queueing. Comparisons show the median across complete rounds and the observed throughput range.
- The matrix uses the pinned clients' supported protocols. The tested nextreq wheel has HTTP/3 disabled. The runner records failed samples and exits nonzero if the selected run is incomplete. It leaves incomplete combinations unranked.

RedC's threaded backend uses the same async public API. These HTTP workloads describe warmed, single-origin loopback traffic. Cold handshakes, HTTP caching, real network latency, and other hardware can shift the results.

To match the published dependencies, add `-c docs/benchmarks/data/versions.txt` when installing the comparison clients and use the RedC source build and machine settings listed on the [benchmarks page](https://red-c.pages.dev/benchmarks/).

## WebSocket and SSE workloads

| Workload | Connections | Traffic |
| --- | ---: | --- |
| `websocket-serial` | 1 | One 64-byte binary echo in flight |
| `websocket` | 32 | One 64-byte binary echo in flight per connection |
| `sse` | 32 | 50 events/s per connection over HTTP/1.1 |

- WebSockets compare RedC, aiohttp, curl_cffi, Niquests, rnet, and websockets. The server disables compression and echoes complete binary messages. The runner checks every echo and reports completed round trips per second, CPU per echo, and p99 round-trip time. RedC shares one WebSocket implementation across its backends, so it has one row.
- SSE compares both RedC backends, aiohttp with aiohttp-sse-client, HTTPX with httpx-sse, and Niquests. The server schedules all streams together, flushes each event, and adds its send timestamp and sequence ID. The runner checks the ID and both data lines of every parsed event. The tables rank by client CPU per event and include p99 latency from the server timestamp to event delivery. Missing, duplicate, and out-of-order events invalidate a trial.
- Both use plaintext loopback and exclude connection setup and warmup from the measurements. CPU includes the client's worker threads and checks. These workloads measure small messages on established connections.
