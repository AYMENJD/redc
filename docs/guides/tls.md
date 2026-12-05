# TLS

Verification is on unless you turn it off.

```python
await client.get("https://example.com", verify=True)
```

`verify=False` skips both the certificate check and the hostname check. Use it against a machine you trust, not against the public internet.

`cert` is a CA bundle, a PEM file, used to check the server. It is not a client certificate. `None` uses the trustifi bundle that ships with the package.

## Version

`tls_version` is the minimum: this version or anything newer. `tls_version_max` is the cap.

```python
async with Client(tls_version="1.2") as client:
    await client.get("https://example.com")                          # 1.2 or later
    await client.get("https://example.com", tls_version="1.3")       # 1.3 or later
    await client.get(
        "https://example.com",
        tls_version="1.2",
        tls_version_max="1.2",
    )                                                                 # 1.2 only
```

The values are `"default"`, `"1.0"`, `"1.1"`, `"1.2"`, and `"1.3"`. `"default"` means TLS 1.2 or newer.

A minimum newer than the maximum raises `ValueError` before the request is sent.

There is no SSL 2 or SSL 3. Those protocols are retired.

## Key exchange groups

Leave `tls_groups` alone unless you have a reason. RedC hands the value to OpenSSL. With no list, OpenSSL offers its default groups and sends two key shares. A server that has the post-quantum hybrid `X25519MLKEM768` uses it. A server that only knows X25519 still connects, without an extra round trip.

A list is colon-separated, most preferred first, and it replaces the default:

```python
async with Client(tls_groups="X25519MLKEM768") as client:  # hybrid or nothing
    await client.get("https://example.com")

await client.get("https://example.com", tls_groups="X25519:P-256:P-384:P-521")  # classical only
```

| Value | Result |
| --- | --- |
| `None` | Send no list. The hybrid where the server has it, `X25519` or another classical curve where it does not. |
| `X25519MLKEM768` | Post-quantum only. The request fails against a server without the hybrid. |
| `*X25519MLKEM768:*X25519` | The hybrid and X25519, nothing else. |
| `X25519:P-256:P-384:P-521` | Classical curves only. |

A list without `*` sends one key share, for its first group. A server that picks another group from the list needs one extra round trip. Put `*` before a name to send a key share for it as well.

The list applies to HTTP/3 connections as well as to HTTP/1.1 and HTTP/2.

A name OpenSSL does not know fails the request with libcurl error 59. `X25519MLKEM768` needs OpenSSL 3.5 or later.

`?` before a name skips it when it is unknown. `DEFAULT` stands for OpenSSL's own list. `-NAME` removes a group from that list. Names are not case-sensitive. The full syntax is in the [OpenSSL documentation](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/), and `openssl list -tls-groups` shows what a build accepts.
