import pytest

from redc import Client
from redc.exceptions import UnsupportedProtocolError, UrlMalformatError


async def test_params_as_dict(client):
    params = {"key1": "value1", "key2": "value2"}
    r = await client.get("/get", params=params)
    r.raise_for_status()

    assert r.json()["args"]["key1"] == "value1"
    assert r.json()["args"]["key2"] == "value2"


async def test_params_list_values(client):
    params = {"key": ["val1", "val2"]}
    r = await client.get("/get", params=params)
    r.raise_for_status()

    assert r.json()["args"]["key"] == ["val1", "val2"]


async def test_params_url_encoding(client):
    params = {"msg": "hello world&goodbye"}
    r = await client.get("/get", params=params)
    r.raise_for_status()

    assert r.json()["args"]["msg"] == "hello world&goodbye"


async def test_params_as_none_value(client):
    params = {"key1": None, "key2": "value2"}
    r = await client.get("/get", params=params)
    r.raise_for_status()

    assert r.json()["args"]["key1"] == ""
    assert r.json()["args"]["key2"] == "value2"


async def test_params_on_url_without_scheme(client_with_no_base, server_url):
    url = server_url.removeprefix("http://")
    r = await client_with_no_base.get(f"{url}/get?a=1", params={"b": "2"})

    assert r.json()["args"] == {"a": "1", "b": "2"}


@pytest.mark.parametrize("params", [None, {"a": "1"}, "a=1"])
@pytest.mark.parametrize(
    ("url", "error"),
    [
        ("http://127.0.0.1:99999999/", UrlMalformatError),
        ("ksa://515", UnsupportedProtocolError),
    ],
)
async def test_params_keep_url_errors(client_with_no_base, url, error, params):
    with pytest.raises(error):
        await client_with_no_base.get(url, params=params)


async def test_params_conversion_error_is_raised(client):
    class Value:
        def __str__(self):
            raise ValueError("bad value")

    with pytest.raises(ValueError, match="bad value"):
        await client.get("/get", params={"a": Value()})

    r = await client.get("/get", params={"a": "1"})
    assert r.json()["args"] == {"a": "1"}


def target(raw):
    return raw.split(b" ", 2)[1].decode()


@pytest.mark.parametrize(
    ("path", "params", "expected"),
    [
        ("/a b", None, "/a%20b"),
        ("/a%20b", None, "/a%20b"),
        ("/\u00e9?q=\u00fc", None, "/%C3%A9?q=%C3%BC"),
        ("/p?x=a b", {"t": "1"}, "/p?x=a%20b&t=1"),
        ("/p?x=1", {"a": "b c&=+\u00e9"}, "/p?x=1&a=b+c%26%3D%2B%C3%A9"),
        ("/p", {"k=": "v", "": "e", "n": None}, "/p?k%3D=v&=e&n="),
        ("/p", {"a": "x\0y", b"b": b"\xff"}, "/p?a=x%00y&b=%FF"),
        ("/p", {"a": (1, True), "s": "~-._"}, "/p?a=1&a=True&s=~-._"),
        ("/p", (("a", "1"), ("a", ["2", "3"])), "/p?a=1&a=2&a=3"),
        ("/p?", {"a": "1"}, "/p?a=1"),
        ("/p?x&", {"a": "1"}, "/p?x&a=1"),
        ("/p?x#top?", {"a": "1"}, "/p?x&a=1"),
        ("", {"a": "1"}, "/?a=1"),
        ("/p", {}, "/p"),
        ("/p", "", "/p"),
        ("/p", "a=1 2&b=%20#c", "/p?a=1%202&b=%20%23c"),
        ("/p?z", b"a=1", "/p?z&a=1"),
    ],
)
async def test_request_target(http1_client, recorder, path, params, expected):
    response = await http1_client.get(recorder.url + path, params=params)
    response.raise_for_status()
    assert target(recorder.requests[0]) == expected


async def test_null_bytes_in_urls_are_rejected(http1_client, recorder):
    for kwargs in ({"url": f"{recorder.url}/a\0b"}, {"url": "x", "params": "a\0b"}):
        with pytest.raises(ValueError, match="null bytes"):
            await http1_client.get(**kwargs)

    assert recorder.requests == []


async def test_invalid_params_raise(http1_client, recorder):
    with pytest.raises(TypeError, match="params must be"):
        await http1_client.get(recorder.url, params=1)

    with pytest.raises(ValueError, match="pairs"):
        await http1_client.get(recorder.url, params=["a"])


async def test_absolute_urls_skip_the_base_url(recorder):
    async with Client(base_url="http://base.invalid/api", http_version="1.1") as client:
        for scheme in ("http", "HTTP"):
            url = recorder.url.replace("http", scheme, 1)
            response = await client.get(f"{url}/x")
            assert response.status_code == 200

    async with Client(base_url=f"{recorder.url}/api", http_version="1.1") as client:
        await client.get("/x?next=http://example.com")

    assert [target(raw) for raw in recorder.requests] == [
        "/x",
        "/x",
        "/api/x?next=http://example.com",
    ]
