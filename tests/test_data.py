import pytest


async def test_data_dict_sent_as_form(client):
    payload = {
        "city": "Jeddah",
        "country": "Saudi Arabia",
    }

    r = await client.post("/post", data=payload)

    body = r.json()

    assert body["form"]["city"] == "Jeddah"
    assert body["form"]["country"] == "Saudi Arabia"

    assert body["json"] is None
    assert body["files"] == {}


async def test_data_dict_sent_as_none(client):
    payload = {
        None: None,
        "city": "Jeddah",
        "country": "Saudi Arabia",
    }

    r = await client.post("/post", data=payload)

    body = r.json()

    assert body["form"][""] == ""
    assert body["form"]["city"] == "Jeddah"
    assert body["form"]["country"] == "Saudi Arabia"

    assert body["json"] is None
    assert body["files"] == {}


@pytest.mark.parametrize("data", [b"ab\x00cd\x00", "ab\x00cd\x00"])
async def test_data_keeps_null_bytes(client, data):
    r = await client.post(
        "/post", data=data, headers={"Content-Type": "application/octet-stream"}
    )

    assert r.json()["data"] == "ab\x00cd\x00"


async def test_form_fields_keep_null_bytes(client):
    r = await client.post("/post", data={"field": b"ab\x00cd"})
    assert r.json()["form"] == {"field": "ab\x00cd"}


@pytest.mark.parametrize("as_dict", [True, False])
async def test_multipart_fields_keep_null_bytes(client, as_dict):
    data = {"field": b"ab\x00cd"}
    r = await client.post(
        "/post",
        data=data if as_dict else list(data.items()),
        files={"file": ("test.txt", "ef\x00gh")},
    )

    assert r.json()["form"] == {"field": "ab\x00cd"}
    assert r.json()["files"] == {"file": "ef\x00gh"}
