---
description: Send JSON, forms, and files, and set the headers, query, cookies, authentication, and redirects of a request.
---

# Requests

`get`, `head`, `post`, `put`, `patch`, `delete`, and `options` all call `request`. The method is the only difference.

```python
await client.get("/search", params={"q": "redc"})
await client.post("/items", json={"name": "widget"})
await client.post("/upload", files={"file": ("notes.txt", data, "text/plain")})
```

## Body

Pass one of `json`, `data` or `files`. Only `data` and `files` go together. `json` with either of them raises `ValueError`.

### JSON

`json` encodes any value and sends `Content-Type: application/json`, unless the request or client headers already set a `Content-Type`. Set `Client(json_encoder=...)` to use your own encoder. It can return `str` or `bytes`.

### Forms and raw bodies

What `data` sends depends on its type:

| `data` | Body |
| --- | --- |
| `dict` or a list of pairs | A URL-encoded form. A list as a `dict` value repeats the field. |
| `bytes`, `bytearray`, `memoryview` or `str` | The body as it is. `str` is sent as UTF-8. |
| A binary file object | The file from its current position, streamed as it is read. |
| [`AsyncBody`](streaming.md#async-uploads) | What an async iterator yields. |

```python
await client.post("/login", data={"user": "ada", "scope": ["read", "write"]})
await client.put("/blob", data=payload, headers={"Content-Type": "application/octet-stream"})

with open("backup.tar", "rb") as file:
    await client.put("/backup", data=file)
```

Set a `Content-Type` for raw bodies. Without one, libcurl labels `bytes` and `str` as `application/x-www-form-urlencoded`. File objects are sent without a type.

A file object is anything with `readinto`. If it raises, that exception is raised to you and the upload stops. A file opened in text mode raises `TypeError`.

### Files

`files` sends a multipart form. A value is `bytes`, a file object, a path as a `str`, or a tuple of `(filename, value)`, `(filename, value, content_type)` or `(filename, value, content_type, headers)`. `data` adds the other fields of the form.

```python
await client.post(
    "/photos",
    data={"album": "summer"},
    files={"photo": ("beach.jpg", image, "image/jpeg")},
)
```

A path that does not exist raises `FileNotFoundError`. To repeat a field, pass a list of pairs:

```python
files = [("images", ("one.png", first)), ("images", ("two.png", second))]
await client.post("/images", files=files)
```

## Headers, query, cookies

`headers` merges over the client headers. A value of `None` or `""` sends the header without a value. A line break or a null byte in a header raises `ValueError`.

`params` is added to the query string the URL already has. RedC encodes the names and values, and a list repeats the name:

```python
await client.get("/search?page=2", params={"q": "a & b", "tag": ["new", "sale"]})
# /search?page=2&q=a+%26+b&tag=new&tag=sale
```

A `str` or `bytes` is used as a finished query string, so encode it yourself.

`cookies` is a dict sent as `Cookie`.

With `persist_cookies=True`, `Set-Cookie` from one response is stored on the client and sent on the next request to that host.

## Auth

A tuple is username and password. The default scheme is Basic. Pass the scheme as the third item: `"digest"`, `"digest_ie"`, `"ntlm"`, or `"any"`.

A string is a bearer token:

```python
await client.get("/me", auth="secret-token")
await client.get("/me", auth=("user", "pass", "digest"))
```

`Client(auth=...)` sends the same credentials with every request, whatever its host, so do not use such a client for other servers. `auth=""` on a request sends none.

## Redirects

`allow_redirects=True` follows up to 30 redirects. A number sets that limit. `False` returns the redirect itself.

The status decides what the next request looks like:

| Status | Next request |
| --- | --- |
| 301, 302 | `POST` becomes `GET` without a body. Other methods stay as they are. |
| 303 | `GET` without a body. `HEAD` stays `HEAD`. |
| 307, 308 | The same method and body. |

A file body is read again from where it started, so the file must be seekable. An `AsyncBody` can only be sent once.

`auth` is not sent to another host after a redirect. A redirect can only go to `http` or `https`. A redirect to a file raises `UnsupportedProtocolError`.

## The URL you pass

With `base_url`, a path is added to the end of it. An absolute `http://` or `https://` URL is used as it is. Spaces and characters outside ASCII are percent-encoded, and `response.url` shows the encoded URL.

A request can only go to `http` or `https`. To read local files with `file://` URLs, allow it on the client:

```python
async with Client(allow_file_urls=True) as client:
    response = await client.get("file:///tmp/notes.txt")
```

Leave it off when URLs come from someone else, since they could then read any file your program can. A `file://` request cannot have a body, and `stream()` and `sse()` do not accept it.

Pass `netrc_file` to enable authentication from a specific netrc file:

```python
client = Client(netrc_file="/home/user/.netrc")
```

When `netrc_file` is omitted or `None`, netrc authentication is disabled. Explicit `auth=` or an `Authorization` header takes precedence.
