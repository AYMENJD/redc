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
