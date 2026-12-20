# Async HTTP benchmarks

Compare both RedC backends with aiohttp, curl_cffi, HTTPX, nextreq, Niquests, primp, pyreqwest, and rnet. The runner builds and starts its own loopback server and writes the raw samples, package versions, and run settings to JSON.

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

See `python benchmark/run.py --help` for client and workload filters. On Linux, you can pin the server and client to disjoint sets of CPUs. Choose numbers from your machine and avoid sharing physical cores between the processes if possible.

```sh
python benchmark/run.py --server-cpus 2,4,10 --client-cpus 6,8 --output pinned.json
python benchmark/report.py pinned.json --tabs
```

## Run in GitHub Actions

The [Benchmark workflow](https://github.com/AYMENJD/redc/actions/workflows/benchmark.yml) starts after a successful **Build and Publish Wheels** run. To run it on demand, select **Run workflow** and optionally set `redc_version` to a published version. The workflow resolves RedC once and installs that version from PyPI on Linux x64, macOS arm64, and Windows x64.

Each job publishes tables for its runner and uploads the raw samples and pip's wheel installation report. Incomplete runs keep any results they collected and fail the corresponding job. Compare clients within a job because the hosted runners use different hardware.

## What it measures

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

RedC's threaded backend still uses the same async public API. Blocking clients and async wrappers around blocking requests are outside the comparison. These workloads describe warmed, single-origin loopback traffic. Cold handshakes, HTTP caching, WebSockets, real network latency, and other hardware can shift the results.

To match the published dependencies, add `-c docs/benchmarks/data/versions.txt` when installing the comparison clients and use the RedC source build and machine settings listed on the [benchmarks page](https://red-c.pages.dev/benchmarks/).
