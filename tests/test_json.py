import pytest

from redc import Client


async def test_json_request_body(client):
    data = {"key": "value", "numbers": [1, 2, 3]}
    r = await client.post("/post", json=data)

    assert r.status_code == 200
    assert r.json()["json"] == data
    assert r.json()["headers"]["Content-Type"] == "application/json"


async def test_json_response_parsing(client):
    r = await client.get("/json")

    assert r.status_code == 200
    data = r.json()

    assert isinstance(data, dict)
    assert "slideshow" in data


async def test_json_decoding_error(client):
    r = await client.get("/html")

    assert r.status_code == 200
    with pytest.raises(Exception):
        r.json()


async def test_json_leaves_caller_headers_unchanged(client):
    headers = {"X-Test": "1"}
    r = await client.post("/post", json={"a": 1}, headers=headers)

    assert r.json()["headers"]["Content-Type"] == "application/json"
    assert headers == {"X-Test": "1"}


@pytest.mark.parametrize("name", ["Content-Type", "content-type", b"Content-Type"])
async def test_json_keeps_request_content_type(client, name):
    r = await client.post(
        "/post", json={"a": 1}, headers={name: "application/vnd.api+json"}
    )

    assert r.json()["headers"]["Content-Type"] == "application/vnd.api+json"
    assert r.json()["json"] == {"a": 1}


async def test_json_keeps_client_content_type(server_url, backend):
    async with Client(
        base_url=server_url,
        headers={"Content-Type": "application/vnd.api+json"},
        backend="threaded" if backend == "threaded" else "asyncio",
    ) as client:
        r = await client.post("/post", json={"a": 1})
        assert r.json()["headers"]["Content-Type"] == "application/vnd.api+json"

        r = await client.post(
            "/post", json={"a": 1}, headers={"content-type": "application/json"}
        )
        assert r.json()["headers"]["Content-Type"] == "application/json"
