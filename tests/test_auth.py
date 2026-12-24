from base64 import b64encode

import pytest

from redc import Client
from redc.exceptions import HTTPError


async def test_basic_auth(client):
    user = "user"
    pwd = "pass"

    r = await client.get(f"/basic-auth/{user}/{pwd}", auth=(user, pwd))
    assert r.status_code == 200

    data = r.json()
    assert data["authenticated"] is True
    assert data["user"] == user


async def test_basic_auth_fail(client):
    user = "user"
    pwd = "pass"

    with pytest.raises(HTTPError):
        await client.get(f"/basic-auth/{user}/{pwd}", auth=(user, "wrong"))


async def test_hidden_basic_auth(client):
    user = "user"
    pwd = "pass"
    r = await client.get(f"/hidden-basic-auth/{user}/{pwd}", auth=(user, pwd))
    assert r.status_code == 200


async def test_bearer_auth(client):
    token = "mytoken"
    r = await client.get("/bearer", auth=token)

    assert r.status_code == 200
    assert r.json()["authenticated"] is True


async def test_digest_auth(client):
    user = "user"
    pwd = "pass"
    r = await client.get(f"/digest-auth/auth/{user}/{pwd}", auth=(user, pwd, "digest"))

    assert r.status_code == 200


async def test_opt_in_netrc(server_url, tmp_path, backend):
    creds = tmp_path / "netrc"
    creds.write_text("machine 127.0.0.1 login user password pass\n")
    creds.chmod(0o600)

    async with Client(
        backend="asyncio" if backend == "async" else backend,
        netrc_file=creds,
    ) as client:
        url = server_url + "/basic-auth/user/pass"
        assert (await client.get(url)).status_code == 200
        assert (await client.get(url, auth=("other", "pass"))).status_code == 401
        assert (
            await client.get(url, headers={"Authorization": "Bearer bad"})
        ).status_code == 401


@pytest.mark.parametrize(
    ("user", "password"), [("user", "a:b"), ("us er", ""), ("\u00fcser", "p\u00e4ss\n")]
)
async def test_basic_credentials(http1_client, recorder, user, password):
    await http1_client.get(recorder.url, auth=(user, password))
    expected = b64encode(f"{user}:{password}".encode())
    assert b"\r\nAuthorization: Basic " + expected + b"\r\n" in recorder.requests[0]


async def test_digest_user_with_a_colon(http1_client, recorder):
    recorder.reply("/", 401, [("WWW-Authenticate", 'Digest realm="r", nonce="n"')])
    await http1_client.get(recorder.url, auth=("a:b", "c", "digest"))
    assert b'username="a:b"' in recorder.requests[1]


@pytest.mark.parametrize("auth", [("a\0b", "c"), ("a\r\nb", "c"), ("a", "b\0c")])
async def test_invalid_credentials_raise(http1_client, recorder, auth):
    with pytest.raises(ValueError, match="must not contain"):
        await http1_client.get(recorder.url, auth=auth)

    assert recorder.requests == []
