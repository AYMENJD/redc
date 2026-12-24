import pytest


@pytest.mark.parametrize("text", ["a\r\nInjected: 1", "a\nInjected: 1", "a\0b"])
@pytest.mark.parametrize(
    "make",
    [
        lambda text: {"headers": {"X-Test": text}},
        lambda text: {"headers": {"X-Test": text.encode()}},
        lambda text: {"headers": {f"X-{text}": "1"}},
        lambda text: {"cookies": {"name": text}},
        lambda text: {"cookies": {text: "value"}},
        lambda text: {"auth": text},
        lambda text: {"files": {"f": ("a.txt", b"data", text)}},
        lambda text: {"files": {"f": ("a.txt", b"data", "text/plain", {"X": text})}},
    ],
    ids=[
        "header-value",
        "header-bytes",
        "header-name",
        "cookie-value",
        "cookie-name",
        "bearer-token",
        "file-type",
        "file-header",
    ],
)
async def test_line_breaks_and_null_bytes_are_rejected(
    http1_client, recorder, make, text
):
    with pytest.raises(ValueError, match="line breaks or null bytes"):
        await http1_client.post(recorder.url, **make(text))

    assert recorder.requests == []

    response = await http1_client.get(recorder.url)
    assert response.status_code == 200


@pytest.mark.parametrize("method", ["", "GET /", "GET / HTTP/1.1\r\nX: 1", "GET\0"])
async def test_invalid_methods_are_rejected(http1_client, recorder, method):
    with pytest.raises(ValueError, match="method"):
        await http1_client.request(method, recorder.url)

    assert recorder.requests == []


async def test_custom_methods_are_sent(http1_client, recorder):
    await http1_client.request("PROPFIND", recorder.url)
    assert recorder.requests[0].startswith(b"PROPFIND / HTTP/1.1\r\n")


async def test_file_part_headers_are_sent(http1_client, recorder):
    file = ("a.txt", b"data", "text/plain", {"X-Part": "one", "X-Other": "two"})
    await http1_client.post(recorder.url, files={"f": file})
    assert b"X-Part: one\r\nX-Other: two\r\n" in recorder.requests[0]
