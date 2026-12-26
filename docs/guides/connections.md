---
description: Send requests through a proxy, a Unix socket, or a chosen network interface, and control DNS, IPv4, and IPv6.
---

# Connections

These arguments choose the socket. They are client defaults, and a request can override them.

## Local address

`interface` is the local side of the connection. Pass a network interface (`eth0`), an IP address, or a more specific form: `if!eth0` for the interface, `host!192.0.2.10` for the address, `ifhost!eth0!192.0.2.10` for both. A hostname here waits on DNS, so pass a name or an address. On Windows, use an IP address. Interface names are ignored there.

`ip_version` is `"any"`, `"4"`, or `"6"`. It limits which addresses of a hostname may be used, including when a pooled connection is reused. A URL that is already a numeric address is used as written.

```python
async with Client(interface="eth0", ip_version="4") as client:
    await client.get("https://example.com", interface="")  # this call does not bind
```

Binding to an address the machine does not have raises `InterfaceFailedError`.

## Proxy

Set `proxy_url` on the client to use a proxy for every request, or on one request to override it. `http://user:pass@proxy:8080` is enough for proxy authentication. `proxy_url=""` skips the proxy of the client.

Without a `proxy_url`, the `http_proxy`, `HTTPS_PROXY` and `ALL_PROXY` environment variables apply.

`no_proxy` is the list of hosts that skip the proxy. Separate them with commas. `example.com` also matches `www.example.com`, and it does not match `example.com.org`. A network such as `192.168.0.0/16` matches every address in it. `*` skips the proxy for every host.

```python
async with Client(proxy_url="http://proxy:8080", no_proxy="localhost,127.0.0.1") as client:
    await client.get("https://example.com")
    await client.get("http://127.0.0.1:8080")  # direct
```

Leave `no_proxy` as `None` and RedC honors the `no_proxy` or `NO_PROXY` environment variable, when one is set. `""` ignores that variable and sends every host through the proxy.

## Unix sockets

`unix_socket` connects to a filesystem socket instead of the host in the URL. The URL still supplies the request path and the `Host` header. A proxy is not used for that transfer.

```python
async with Client(unix_socket="/var/run/docker.sock") as client:
    info = await client.get("http://localhost/v1.41/info")
```

`unix_socket=""` on a request goes back to TCP. The path limit is 107 bytes on Linux.

## What may be requested

A request can use `http`, `https`, or `file`. A redirect can use `http` or `https` only. Anything else is rejected.

## HTTP/2 prior knowledge

Set `http_version="2-prior-knowledge"` to start cleartext HTTP/2 without an HTTP/1.1 upgrade. For HTTPS, libcurl 8.10.0 and later offer HTTP/2 only in ALPN. Use a dedicated client when all requests to an origin must use this mode, since libcurl can prefer a connection already in the pool.

## WebSockets

See [WebSockets](websockets.md) to open a connection and exchange messages.

## DNS over HTTPS

`Client(doh_url="https://resolver.example/dns-query")` uses libcurl's DNS-over-HTTPS resolver. The resolver's own hostname can use the system resolver for bootstrap. Resolver certificate and hostname verification stay on, including when a request sets `verify=False`. A DoH endpoint can inherit the CA material used by the transfer. SOCKS proxies that perform remote resolution use their own resolver.

Use `dns_servers` to set a comma-separated list of DNS server addresses. This requires a libcurl build with c-ares. Omit the port to use port 53. Enclose IPv6 addresses in brackets when specifying a port:

```python
# IPv4: default port and custom port
client = Client(dns_servers="192.0.2.53,192.0.2.54:5353")

# IPv6: default port and custom port
client = Client(dns_servers="2001:db8::53,[2001:db8::54]:5353")
```

A proxy performing remote resolution uses its own DNS settings.

`Client(happy_eyeballs_delay_ms=100)` controls the delay between libcurl's connection attempts to different addresses. Omit the option to use libcurl's default.
