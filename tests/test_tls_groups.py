import re

import pytest

from redc import Client
from redc.exceptions import CurlError

_HANDSHAKE = re.compile(r"SSL connection using \S+ / \S+ / (\S+)")
# The same curve under the names the TLS libraries use for it
_ALIASES = {
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
}


def _group(response):
    # The key exchange group libcurl reports for the response's connection, as "secp...".
    match = _HANDSHAKE.search(response.verbose)
    assert match is not None, response.verbose
    name = match.group(1).lower()
    return _ALIASES.get(name, name)


def _client(tls_server, tls_cert, **kwargs):
    return Client(
        base_url=tls_server,
        cert=tls_cert,
        verbose=True,
        raise_for_status=True,
        **kwargs,
    )


def test_tls_groups_rejects_non_string():
    with pytest.raises(AssertionError):
        Client(tls_groups=1)


async def test_tls_groups_rejects_non_string_on_request(tls_server, tls_cert):
    async with _client(tls_server, tls_cert) as client:
        with pytest.raises(AssertionError):
            await client.get("/", tls_groups=["P-256"])


@pytest.mark.parametrize(
    ("tls_groups", "group"),
    [
        ("P-256", "secp256r1"),
        ("X25519", "x25519"),
        ("P-384", "secp384r1"),
        ("P-256:X25519", "secp256r1"),
        ("X25519:P-256", "x25519"),
    ],
)
async def test_tls_groups_first_listed_group_is_used(
    tls_server, tls_cert, tls_groups, group
):
    async with _client(tls_server, tls_cert) as client:
        response = await client.get("/", tls_groups=tls_groups, http_version="1.1")
        assert _group(response) == group


@pytest.mark.parametrize(
    ("tls_groups", "groups"),
    [
        ("P-384:X25519", {"secp384r1", "x25519"}),
        ("P-384:X25519:P-256", {"secp384r1", "x25519", "secp256r1"}),
    ],
)
async def test_tls_groups_server_may_prefer_another_listed_group(
    tls_server, tls_cert, tls_groups, groups
):
    # The server chooses among the groups offered. OpenSSL 3.0 takes the first one
    # listed, OpenSSL 3.5 takes X25519 or P-256 ahead of P-384.
    async with _client(tls_server, tls_cert) as client:
        response = await client.get("/", tls_groups=tls_groups, http_version="1.1")
        assert _group(response) in groups


async def test_tls_groups_unknown_name_fails(tls_server, tls_cert):
    async with _client(tls_server, tls_cert) as client:
        with pytest.raises(CurlError) as excinfo:
            await client.get("/", tls_groups="NOTAGROUP", http_version="1.1")
        assert excinfo.value.code == 59


async def test_tls_groups_client_default_and_request_override(
    tls_server, tls_cert, backend
):
    kwargs = {"backend": "threaded"} if backend == "threaded" else {}
    async with _client(tls_server, tls_cert, tls_groups="P-384", **kwargs) as client:
        response = await client.get("/", http_version="1.1")
        assert _group(response) == "secp384r1"

        response = await client.get("/", http_version="1.1", tls_groups="X25519")
        assert _group(response) == "x25519"

        # An empty string drops the client default and hands the choice back.
        response = await client.get("/", http_version="1.1", tls_groups="")
        assert _group(response) != "secp384r1"


async def test_tls_groups_is_not_kept_by_the_next_request(
    tls_server, tls_cert, backend
):
    kwargs = {"backend": "threaded"} if backend == "threaded" else {}
    async with _client(tls_server, tls_cert, **kwargs) as client:
        for _ in range(10):
            response = await client.get(
                "/", tls_groups="P-384", http_version="1.1", keep_alive=False
            )
            assert _group(response) == "secp384r1"

            response = await client.get("/", http_version="1.1", keep_alive=False)
            assert _group(response) != "secp384r1"


@pytest.mark.parametrize(
    "method", ["request", "get", "head", "post", "put", "patch", "delete", "options"]
)
async def test_tls_groups_reaches_every_method(tls_server, tls_cert, method):
    async with _client(tls_server, tls_cert) as client:
        if method == "request":
            response = await client.request(
                "GET", "/", tls_groups="P-384", http_version="1.1"
            )
        else:
            response = await getattr(client, method)(
                "/", tls_groups="P-384", http_version="1.1"
            )
        assert _group(response) == "secp384r1"


async def test_tls_groups_on_http(client):
    response = await client.get("/get", tls_groups="P-384")
    assert response.status_code == 200
