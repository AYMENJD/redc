---
description: Verify servers, use client certificates for mutual TLS, set TLS versions, pin public keys, and control post-quantum key exchange.
---

# TLS

Verification is on unless you turn it off.

```python
await client.get("https://example.com", verify=True)
```

`verify=False` skips both the certificate check and the hostname check, for one request or for every request of a `Client`. Use it against a machine you trust, not against the public internet.

`cert` is a CA bundle, a PEM file, used to check the server. For a client certificate, see [below](#client-certificates). `None` uses the trustifi bundle that ships with the package.

## Client certificates

Some servers ask the client for a certificate too, which is called mutual TLS. Set it on the client:

```python
async with Client(client_cert=("client.pem", "client-key.pem")) as client:
    await client.get("https://internal.example.com")
```

Pass one path when a single PEM file holds both the certificate and its key. Pass the password of an encrypted key as a third item. WebSockets use the certificate too.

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

Leave `tls_groups` alone unless you have a reason. RedC hands the value to its TLS library, AWS-LC. With no list, it offers its default groups and sends two key shares, one for the post-quantum hybrid `X25519MLKEM768` and one for `X25519`. A server that has the hybrid uses it. A server that only knows X25519 still connects, without an extra round trip.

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
| `X25519MLKEM768:X25519` | The hybrid and X25519, nothing else. |
| `X25519:P-256:P-384:P-521` | Classical curves only. |

A list sends one key share, for its first group. A server that picks another group from the list needs one extra round trip. When the list has a post-quantum group and a classical one, it sends a key share for the first of each kind as well, so `X25519MLKEM768:X25519` connects without the extra round trip both where the server has the hybrid and where it only knows X25519.

The list applies to HTTP/3 connections as well as to HTTP/1.1 and HTTP/2.

The names are `X25519`, `P-256`, `P-384`, `P-521` and `X25519MLKEM768`. They are case-sensitive, and AWS-LC also takes `prime256v1`, `secp384r1`, `secp521r1` and `x25519` for the first four. A name it does not know fails the request with libcurl error 59.

## CA bundle in memory

`Client(ca_bundle=pem_bytes)` loads trusted server CA certificates from PEM bytes. Pass a string or path object to load them from a file. An explicit per-request `cert` file overrides the client default for that request.

`Client(pinned_public_key="sha256//…")` pins the server's SubjectPublicKeyInfo using a base64-encoded SHA-256 hash. Libcurl also accepts a public key file. Normal certificate and hostname checks still apply with the default `verify=True`.

`Client(require_ocsp_staple=True)` requires a valid stapled OCSP response during TLS certificate verification on supporting libcurl TLS backends. It leaves CA and hostname verification enabled. The option is intended for servers configured to staple OCSP responses.
