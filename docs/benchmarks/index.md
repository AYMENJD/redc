---
description: Reproducible async HTTP benchmarks for RedC, aiohttp, HTTPX, curl_cffi, and other Python clients.
hide:
  - navigation
---

# Benchmarks

Both RedC backends alongside eight other async Python HTTP clients. Seven workloads cover pooled requests, multiplexed HTTP/2 and HTTP/3, and buffered downloads.

<div class="results-summary" markdown>

<div markdown>
**21,059** requests/s<br>
RedC threaded · HTTP/1.1 · 64 in flight
</div>

<div markdown>
**22,526** requests/s<br>
RedC asyncio · HTTP/2 · 64 in flight
</div>

<div markdown>
**299** MiB/s<br>
RedC asyncio · 1 MiB downloads · eight in flight
</div>

</div>

## Compare workloads

The tables show medians from 5 runs. Throughput ranges are in parentheses. CPU is client process time per completed request, including worker threads. p99 includes time spent waiting for a connection.

=== "HTTP/1.1"

    64 in flight, one-byte responses, reused plaintext connections.

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC threaded** | 21,059 (17,618–21,320) | 64.6 | 4.64 |
    | nextreq | 17,896 (15,317–23,060) | 96.7 | 5.86 |
    | **RedC asyncio** | 16,221 (15,021–17,289) | 61.4 | 5.72 |
    | primp | 8,648 (7,354–9,473) | 182.2 | 16.99 |
    | aiohttp | 7,068 (6,714–7,636) | 141.5 | 12.96 |
    | pyreqwest | 6,130 (5,253–6,368) | 196.8 | 17.18 |
    | curl_cffi | 4,818 (4,708–4,938) | 207.5 | 18.37 |
    | rnet | 3,667 (3,596–3,723) | 342.6 | 29.49 |
    | Niquests | 1,431 (1,115–1,545) | 698.5 | 66.46 |
    | HTTPX | 208 (183–223) | 2,554.0 | 1,017.76 |

=== "HTTP/2"

    64 in flight, one-byte responses, one reused TLS connection.

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 22,526 (21,942–25,802) | 36.4 | 4.74 |
    | **RedC threaded** | 21,528 (19,783–22,736) | 51.6 | 5.05 |
    | primp | 9,815 (8,864–10,162) | 150.7 | 13.44 |
    | pyreqwest | 7,012 (6,714–7,922) | 171.3 | 12.87 |
    | curl_cffi | 5,546 (5,492–5,622) | 178.0 | 17.40 |
    | rnet | 4,843 (4,796–4,897) | 250.8 | 20.70 |
    | nextreq | 2,024 (1,606–2,171) | 347.2 | 38.21 |
    | Niquests | 1,443 (1,244–1,506) | 688.9 | 55.37 |
    | HTTPX | 451 (391–488) | 1,333.1 | 169.65 |

=== "HTTP/3"

    64 in flight, one-byte responses, one reused QUIC connection.

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 23,443 (19,066–24,611) | 40.0 | 4.83 |
    | **RedC threaded** | 20,091 (17,429–21,509) | 66.5 | 5.22 |
    | curl_cffi | 5,344 (5,308–5,631) | 183.6 | 19.25 |
    | Niquests | 1,706 (1,670–1,818) | 586.1 | 50.02 |

=== "1 MiB downloads"

    Eight concurrent, buffered HTTP/1.1 downloads of 1 MiB each.

    | Client | MiB/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 299 (249–384) | 2,839.5 | 53.76 |
    | **RedC threaded** | 295 (260–304) | 3,385.9 | 43.99 |
    | pyreqwest | 295 (239–314) | 3,234.4 | 50.32 |
    | aiohttp | 295 (270–300) | 3,244.5 | 49.51 |
    | nextreq | 287 (256–291) | 4,203.9 | 54.83 |
    | curl_cffi | 268 (259–270) | 3,677.3 | 57.51 |
    | Niquests | 237 (188–255) | 4,209.8 | 47.82 |
    | primp | 205 (185–239) | 4,153.5 | 51.31 |
    | HTTPX | 143 (95–153) | 5,240.1 | 94.84 |
    | rnet | Incomplete (4/5) | | |

    One rnet worker exited with SIGSEGV in the main run. A separate three-run check had a median of 310 MiB/s (286–314). [Follow-up samples](data/rnet-download-check.json)

=== "Serial"

    One in flight, one-byte responses over plaintext HTTP/1.1.

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 2,369 (1,620–2,645) | 148.7 | 0.72 |
    | pyreqwest | 2,194 (1,877–2,367) | 197.0 | 0.87 |
    | **RedC threaded** | 2,118 (1,980–2,290) | 204.0 | 0.85 |
    | aiohttp | 1,910 (1,516–2,056) | 243.8 | 0.88 |
    | nextreq | 1,852 (1,259–1,957) | 276.7 | 1.04 |
    | primp | 1,786 (1,683–2,009) | 266.2 | 0.96 |
    | rnet | 1,527 (1,475–1,681) | 368.2 | 1.21 |
    | curl_cffi | 1,445 (1,004–1,464) | 382.1 | 1.13 |
    | Niquests | 1,023 (834–1,053) | 663.1 | 1.68 |
    | HTTPX | 399 (388–418) | 1,323.1 | 3.66 |

=== "Serial over TLS"

    One in flight, one-byte responses over reused HTTPS (HTTP/1.1).

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 2,247 (2,028–2,391) | 160.2 | 0.82 |
    | pyreqwest | 2,153 (1,504–2,209) | 209.2 | 0.86 |
    | **RedC threaded** | 1,910 (1,794–2,083) | 235.7 | 1.01 |
    | aiohttp | 1,844 (1,355–1,867) | 242.2 | 0.99 |
    | primp | 1,814 (1,276–1,864) | 282.1 | 1.05 |
    | nextreq | 1,692 (1,392–1,794) | 286.6 | 1.16 |
    | rnet | 1,579 (1,156–1,666) | 367.7 | 1.14 |
    | curl_cffi | 1,327 (1,256–1,420) | 393.3 | 1.23 |
    | Niquests | 880 (711–979) | 751.3 | 1.92 |
    | HTTPX | 375 (304–398) | 1,411.4 | 3.83 |

=== "5 ms server delay"

    64 in flight, one-byte HTTP/1.1 responses after a 5 ms server delay.

    | Client | Requests/s | CPU (µs/req) | p99 (ms) |
    | --- | ---: | ---: | ---: |
    | **RedC asyncio** | 9,294 (8,930–9,437) | 61.1 | 8.65 |
    | nextreq | 9,004 (8,686–9,227) | 114.9 | 9.46 |
    | **RedC threaded** | 8,748 (8,539–8,792) | 56.0 | 8.90 |
    | primp | 6,803 (6,665–6,950) | 187.3 | 14.52 |
    | aiohttp | 6,068 (5,557–6,654) | 164.1 | 14.08 |
    | pyreqwest | 4,949 (4,690–5,045) | 175.4 | 20.25 |
    | curl_cffi | 4,419 (3,635–4,536) | 223.8 | 19.80 |
    | rnet | 3,549 (2,918–4,136) | 352.4 | 26.84 |
    | Niquests | 1,533 (1,129–1,587) | 652.4 | 53.05 |
    | HTTPX | 181 (138–200) | 2,937.5 | 1,121.89 |

## Run the benchmark

From the repository root, use CPython 3.13 and Go 1.26. The runner starts its own loopback server and writes the results to JSON.

```sh
python -m pip install --upgrade --pre --only-binary=:all: redc
python -m pip install --only-binary=:all: -r benchmark/requirements.txt
python benchmark/run.py
```

The install command selects the newest compatible RedC wheel, including prereleases. The GitHub Actions workflow also runs the benchmark after wheel publication, with a separate summary for Linux, macOS, and Windows.

[Benchmark code and setup](https://github.com/AYMENJD/redc/tree/main/benchmark) · [GitHub Actions results](https://github.com/AYMENJD/redc/actions/workflows/benchmark.yml) · [Raw samples and environment](data/results.json) · [Dependency versions](data/versions.txt)

To reproduce the published setup, use the source build, dependency versions, and CPU assignments below.

## Method

- **System.** Intel Core i5-12450H on WSL2 with CPython 3.13.5, Go 1.26.0, and the default asyncio loop. The Go server was pinned to CPUs 2, 4, 10. Each client process was pinned to CPUs 6, 8.
- **Builds.** RedC 1.0.2b2 is a local release wheel from source revision [`4c1c840`](https://github.com/AYMENJD/redc/commit/4c1c8400f94694eaddbb601ffba669d36762ebd3), using libcurl 8.24.0, AWS-LC 5.17.0, and zlib-ng. The other clients use published packages with their own HTTP and TLS stacks.
- **Setup.** Each sample uses a fresh client process and one shared session. It establishes a connection, warms up for 400 ms, then measures for 1 second before draining requests in flight. The runner shuffles the comparison order each round.
- **Validation.** Every response is checked for status, protocol, and full body. HTTPS clients verify the benchmark CA. HTTP/2 and HTTP/3 runs require a single observed connection. The tables include clients whose tested builds support each protocol. Both RedC backends use the same async API.

These are warmed, closed-loop measurements on one machine. A narrow lead with overlapping run ranges is uncertain. Cold connections, proxies, real network latency, and other platforms can change the results.
