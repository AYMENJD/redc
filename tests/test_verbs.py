import pytest


async def test_put_request(client):
    r = await client.put("/put", json={"data": "put"})

    assert r.status_code == 200
    assert r.json()["json"] == {"data": "put"}


async def test_patch_request(client):
    r = await client.patch("/patch", json={"data": "patch"})

    assert r.status_code == 200
    assert r.json()["json"] == {"data": "patch"}


async def test_delete_request(client):
    r = await client.delete("/delete")

    assert r.status_code == 200


async def test_head_request(client):
    r = await client.head("/get")

    assert r.status_code == 200
    assert r.text == ""


async def test_options_request(client):
    r = await client.options("/get")

    assert r.status_code == 200


async def test_options_keeps_the_body(http1_client, recorder):
    recorder.reply("/", body=b"allowed")
    response = await http1_client.options(recorder.url)
    assert response.content == b"allowed"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
async def test_empty_body_has_a_length(http1_client, recorder, method):
    await http1_client.request(method, recorder.url)

    head = recorder.requests[0].lower()
    assert b"\r\ncontent-length: 0\r\n" in head
    assert b"content-type" not in head


async def test_known_methods_are_uppercased(http1_client, recorder):
    for method in ("get", "Post", "head", "purge"):
        await http1_client.request(method, recorder.url)

    methods = [raw.split(b" ")[0] for raw in recorder.requests]
    assert methods == [b"GET", b"POST", b"HEAD", b"purge"]
