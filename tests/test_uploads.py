import time
from io import BytesIO

import pytest

from redc import Client


def split(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    return head.lower(), body


@pytest.mark.parametrize("other", [{"data": b"x"}, {"files": {"f": b"x"}}])
async def test_json_cannot_be_combined(http1_client, recorder, other):
    with pytest.raises(ValueError, match="json cannot be combined"):
        await http1_client.post(recorder.url, json={"a": 1}, **other)

    assert recorder.requests == []


async def test_json_encoder_can_return_str(recorder):
    async with Client(json_encoder=lambda value: "caf\u00e9") as client:
        await client.post(recorder.url, json={})

    assert split(recorder.requests[0])[1] == "caf\u00e9".encode()


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
async def test_buffers_are_sent_as_bytes(http1_client, recorder, wrap):
    await http1_client.post(recorder.url, data=wrap(b"ab\0c"))
    assert split(recorder.requests[0])[1] == b"ab\0c"

    await http1_client.post(recorder.url, files={"f": wrap(b"ab\0c")})
    assert b"\r\n\r\nab\0c\r\n--" in recorder.requests[1]


@pytest.mark.parametrize("data", [1, object(), {"a", "b"}])
async def test_unsupported_data_is_rejected(http1_client, recorder, data):
    with pytest.raises(TypeError, match="data must be"):
        await http1_client.post(recorder.url, data=data)


async def test_text_files_are_rejected(http1_client, recorder, tmp_path):
    path = tmp_path / "text.txt"
    path.write_text("text")

    with path.open() as file:
        with pytest.raises(TypeError, match="binary file object"):
            await http1_client.post(recorder.url, data=file)

        with pytest.raises(TypeError, match="binary file object"):
            await http1_client.post(recorder.url, files={"f": file})


async def test_form_lists_repeat_the_name(http1_client, recorder):
    await http1_client.post(recorder.url, data={"a": ["1", "2"], "b": ("3", 4)})
    assert split(recorder.requests[0])[1] == b"a=1&a=2&b=3&b=4"


async def test_invalid_form_and_file_entries_raise(http1_client, recorder):
    for kwargs in (
        {"data": [("a", "1"), "zz"]},
        {"data": [("a", "1", "2")]},
        {"data": b"raw", "files": {"f": b"x"}},
        {"files": {"f": ("name.txt",)}},
    ):
        with pytest.raises(ValueError):
            await http1_client.post(recorder.url, **kwargs)

    assert recorder.requests == []


async def test_missing_file_path_raises(http1_client, recorder, tmp_path):
    path = str(tmp_path / "missing.txt")

    with pytest.raises(FileNotFoundError, match="missing.txt"):
        await http1_client.post(recorder.url, files={"f": path})

    assert recorder.requests == []


@pytest.mark.parametrize("method", ["POST", "PUT"])
async def test_file_body_has_a_length(http1_client, recorder, tmp_path, method):
    path = tmp_path / "data.bin"
    path.write_bytes(b"0123456789")

    with path.open("rb") as file:
        file.seek(4)
        await http1_client.request(method, recorder.url, data=file)

    head, body = split(recorder.requests[0])
    assert b"content-length: 6" in head
    assert b"transfer-encoding" not in head
    assert b"content-type" not in head
    assert body == b"456789"


async def test_reader_without_seek_is_chunked(http1_client, recorder):
    class Reader:
        def __init__(self):
            self.source = BytesIO(b"data")

        def readinto(self, destination):
            return self.source.readinto(destination)

    await http1_client.put(recorder.url, data=Reader())
    head, body = split(recorder.requests[0])
    assert b"transfer-encoding: chunked" in head
    assert body == b"data"


@pytest.mark.parametrize("multipart", [False, True])
async def test_files_are_sent_again_after_a_redirect(http1_client, recorder, multipart):
    recorder.reply("/start", 307, [("Location", "/final")])
    file = BytesIO(b"skip" + b"x" * 200_000)
    file.seek(4)
    body = {"files": {"f": ("a.bin", file)}} if multipart else {"data": file}

    response = await http1_client.post(f"{recorder.url}/start", **body)
    response.raise_for_status()

    first, final = (split(raw)[1] for raw in recorder.requests)
    assert first == final
    assert first.count(b"x") >= 200_000


async def test_failed_rewind_raises_the_error(http1_client, recorder):
    class Broken(BytesIO):
        def seek(self, position, whence=0):
            if recorder.requests:
                raise OSError("cannot rewind")

            return super().seek(position, whence)

    recorder.reply("/start", 307, [("Location", "/final")])

    with pytest.raises(OSError, match="cannot rewind"):
        await http1_client.post(f"{recorder.url}/start", data=Broken(b"data"))


@pytest.mark.parametrize(
    "make",
    [
        lambda body: {"data": body},
        lambda body: {"data": BytesIO(body)},
        lambda body: {"data": {"a": body}},
        lambda body: {"json": body.decode()},
        lambda body: {"files": {"f": body}},
    ],
    ids=["bytes", "file", "form", "json", "multipart"],
)
async def test_large_bodies_do_not_wait_for_100_continue(http1_client, recorder, make):
    start = time.perf_counter()
    response = await http1_client.post(recorder.url, **make(b"x" * 1_500_000))
    elapsed = time.perf_counter() - start

    response.raise_for_status()
    assert b"expect:" not in split(recorder.requests[0])[0]
    assert elapsed < 0.9


async def test_expect_header_can_be_requested(http1_client, recorder):
    await http1_client.post(
        recorder.url, data=b"x" * 1_500_000, headers={"Expect": "100-continue"}
    )
    assert b"\r\nexpect: 100-continue" in split(recorder.requests[0])[0]
