import pytest

from redc import Client
from redc.utils import Headers


async def test_headers(client):
    r = await client.get(
        "/response-headers?city=Jeddah",
    )

    assert r.headers["city"] == "Jeddah"


async def test_custom_headers(client):
    headers = {"X-My-Header": "test-value"}
    r = await client.get("/headers", headers=headers)

    assert r.json()["headers"]["X-My-Header"] == "test-value"


async def test_none_headers(client):
    r = await client.get("/headers", headers={"X-RedC": None})
    assert r.json()["headers"]["X-Redc"] == ""


async def headers_case_insensitive(client):
    r = await client.get("/headers", headers={"X-RedC": "515"})

    assert "x-ReDc" in r.headers
    assert "X-redC" in r.headers

    assert r.headers["x-redc"] == "515"


async def test_empty_headers(client):
    r = await client.get("/get", headers={"X-Redc-Test": "", "X-Via": "redc"})

    data = r.json()

    assert data["headers"]["X-Redc-Test"] == ""
    assert data["headers"]["X-Via"] == "redc"


async def test_empty_headers_response(client):
    r = await client.get(
        "/response-headers?city=&country=",
    )

    assert r.headers["city"] == ""
    assert r.headers["country"] == ""


async def test_user_agent_override(client):
    headers = {"User-Agent": "test-redc/0.0.0"}
    r = await client.get("/user-agent", headers=headers)

    assert r.json()["user-agent"] == "test-redc/0.0.0"


async def test_cached_default_headers_allow_overrides_and_mutation(server_url, backend):
    headers = {f"X-Redc-Padding-{i}": "value" for i in range(32)}
    headers["X-Redc-Default"] = "original"

    async with Client(
        base_url=server_url,
        headers=headers,
        backend="threaded" if backend == "threaded" else "asyncio",
        pool_min_size=1,
        pool_max_size=1,
    ) as client:
        response = await client.get("/headers")
        assert response.json()["headers"]["X-Redc-Default"] == "original"

        response = await client.get("/headers", headers={"X-Redc-Default": "override"})
        assert response.json()["headers"]["X-Redc-Default"] == "override"

        response = await client.get("/headers")
        assert response.json()["headers"]["X-Redc-Default"] == "original"

        defaults = client.default_headers
        assert defaults.pop("X-Redc-Default") == "original"
        defaults["X-Redc-Default"] = "updated"

        response = await client.get("/headers")
        assert response.json()["headers"]["X-Redc-Default"] == "updated"


async def test_default_header_mutations_reach_subsequent_requests(client):
    defaults = client.default_headers
    try:
        defaults["X-Redc-Default"] = "first"
        response = await client.get("/headers")
        assert response.json()["headers"]["X-Redc-Default"] == "first"

        assert defaults.pop("X-Redc-Default") == "first"
        defaults.update({"X-Redc-Default": "second"})
        response = await client.get("/headers", headers={"X-Per-Request": "extra"})
        assert response.json()["headers"]["X-Redc-Default"] == "second"
        assert response.json()["headers"]["X-Per-Request"] == "extra"

        response = await client.get("/headers", headers={"X-Redc-Default": "override"})
        assert response.json()["headers"]["X-Redc-Default"] == "override"
        assert defaults["X-Redc-Default"] == "second"
    finally:
        defaults.pop("X-Redc-Default", None)

    response = await client.get("/headers")
    assert "X-Redc-Default" not in response.json()["headers"]


async def test_links_parsing_edge_cases(client):
    complex_link_header = (
        '<https://example.com/style1.css>; rel="stylesheet", '
        '<https://example.com/style2.css>; rel="stylesheet", '
        '<https://example.com/chapter2>; rel="prev"; title="Previous; Chapter"'
    )

    r = await client.get("/response-headers", params={"Link": complex_link_header})

    links = r.links

    assert isinstance(links, list)
    assert len(links) == 3

    stylesheets = [x for x in links if x.get("rel") == "stylesheet"]
    assert len(stylesheets) == 2
    assert stylesheets[0]["url"] == "https://example.com/style1.css"
    assert stylesheets[1]["url"] == "https://example.com/style2.css"

    prev_link = next(x for x in links if x.get("rel") == "prev")
    assert prev_link["title"] == "Previous; Chapter"


async def test_default_header_reassignment_replaces_the_value(server_url, backend):
    async with Client(
        base_url=server_url,
        headers={"Authorization": "Bearer old"},
        backend="threaded" if backend == "threaded" else "asyncio",
    ) as client:
        client.default_headers["authorization"] = "Bearer new"
        response = await client.get("/headers")
        assert response.json()["headers"]["Authorization"] == "Bearer new"

        client.default_headers.update({"AUTHORIZATION": "Bearer newer"})
        response = await client.get("/headers")
        assert response.json()["headers"]["Authorization"] == "Bearer newer"


def test_headers_assignment_replaces_and_add_combines():
    headers = Headers({"X-A": "1", "Set-Cookie": "a=1"})
    headers["x-a"] = "2"
    headers["set-cookie"] = "b=2"
    assert headers == {"x-a": "2", "set-cookie": "b=2"}

    headers.add("X-A", "3")
    headers.add("Set-Cookie", "c=3")
    headers.add("Set-Cookie", "d=4")
    headers.add("X-B", "1")
    assert headers == {
        "x-a": "2, 3",
        "set-cookie": ["b=2", "c=3", "d=4"],
        "x-b": "1",
    }


async def test_default_headers_are_normalized(recorder):
    headers = {b"X-Bytes": b"value", "X-Number": 0, "X-Empty": None}

    async with Client(headers=headers, http_version="1.1") as client:
        for kwargs in ({}, {"data": b"x"}, {"json": 1}, {"headers": {"X-Bytes": "b"}}):
            await client.post(recorder.url, **kwargs)

    for request in recorder.requests:
        head = request.split(b"\r\n\r\n")[0] + b"\r\n"
        assert b"\r\nx-number: 0\r\n" in head
        assert b"\r\nx-empty:" in head

    kept = [b"x-bytes: value\r\n" in request for request in recorder.requests]
    assert kept == [True, True, True, False]
    assert b"\r\nx-bytes: b\r\n" in recorder.requests[3]


async def test_default_headers_must_be_a_dict():
    with pytest.raises(TypeError, match="headers must be a dict"):
        Client(headers=[("a", "b")])


async def test_body_headers_do_not_leak_between_requests(http1_client, recorder):
    for _ in range(2):
        await http1_client.post(recorder.url, json={})
        await http1_client.post(recorder.url)
        await http1_client.post(recorder.url, data=b"x")

    types = [r.lower().count(b"content-type:") for r in recorder.requests]
    assert types == [1, 0, 1] * 2


def test_headers_copies_and_merges_ignore_case():
    headers = Headers({"Accept": "a", "X-One": "1"})

    copied = headers.copy()
    copied["ACCEPT"] = "b"
    assert (copied["accept"], headers["accept"]) == ("b", "a")

    merged = headers | {"ACCEPT": "c", "X-Two": "2"}
    assert isinstance(merged, Headers)
    assert merged == {"accept": "c", "x-one": "1", "x-two": "2"}
    assert {"ACCEPT": "c", "X-Two": "2"} | headers == {
        "accept": "a",
        "x-one": "1",
        "x-two": "2",
    }

    headers |= {"X-ONE": "3"}
    assert isinstance(headers, Headers)
    assert headers["x-one"] == "3"

    with pytest.raises(TypeError):
        headers | 1
