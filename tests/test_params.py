import pytest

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
