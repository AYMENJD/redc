from io import BytesIO

import pytest

from redc.exceptions import TooManyRedirectsError


async def test_follow_redirect(client):
    r = await client.get("/redirect/1")

    assert r.status_code == 200
    assert r.redirect_count == 1


async def test_disallow_redirects(client):
    r = await client.get("/redirect/1", allow_redirects=False)

    assert r.is_redirect
    assert r.status_code in (301, 302)


async def test_is_permanent_redirect(client):
    r = await client.get("/redirect-to?url=/get&status_code=308", allow_redirects=False)

    assert r.is_permanent_redirect
    assert r.status_code == 308


async def test_follow_redirect_20(client):
    r = await client.get("/redirect/20")

    assert r.status_code == 200
    assert r.redirect_count == 20
    assert len(r.history) == 20


async def test_allow_redirect_10(client):
    with pytest.raises(TooManyRedirectsError):
        await client.get("/redirect/11", allow_redirects=10)


async def test_redirect_307_preserves_post(client):
    r = await client.post(
        "/redirect-to?url=/post&status_code=307", json={"test": "data"}
    )

    assert r.status_code == 200
    assert r.json()["json"] == {"test": "data"}
    assert r.url.endswith("/post")


@pytest.mark.parametrize("body", [{}, {"data": b"body"}, {"json": {"a": 1}}, "stream"])
@pytest.mark.parametrize(
    ("status", "method", "expected"),
    [
        (301, "POST", "GET"),
        (302, "POST", "GET"),
        (303, "POST", "GET"),
        (307, "POST", "POST"),
        (308, "POST", "POST"),
        (301, "PUT", "PUT"),
        (302, "PATCH", "PATCH"),
        (303, "PUT", "GET"),
        (303, "DELETE", "GET"),
        (307, "DELETE", "DELETE"),
    ],
)
async def test_redirect_method(http1_client, recorder, status, method, expected, body):
    if body == "stream":
        body = {"data": BytesIO(b"body")}

    recorder.reply("/start", status, [("Location", "/final")])
    response = await http1_client.request(method, f"{recorder.url}/start", **body)
    response.raise_for_status()

    first, final = recorder.requests
    assert final.startswith(f"{expected} /final HTTP/1.1\r\n".encode())

    sent, repeated = (raw.split(b"\r\n\r\n", 1)[1] for raw in (first, final))
    assert repeated == (sent if expected == method else b"")


async def test_redirect_303_keeps_head(http1_client, recorder):
    recorder.reply("/start", 303, [("Location", "/final")])
    await http1_client.head(f"{recorder.url}/start")
    assert recorder.requests[1].startswith(b"HEAD /final ")


async def test_cookies_include_the_final_response(http1_client, recorder):
    recorder.reply(
        "/start",
        302,
        [("Location", "/final"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=1")],
    )
    recorder.reply(
        "/final", 200, [("Set-Cookie", "b=2; Path=/"), ("Set-Cookie", "c=3")]
    )

    response = await http1_client.get(f"{recorder.url}/start")
    assert response.cookies == {"a": "1", "b": "2", "c": "3"}
    assert [entry.status_code for entry in response.history] == [302]
