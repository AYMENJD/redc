import struct

import pytest

from redc import Client
from redc.exceptions import CurlError

_GROUP_NAMES = {23: "secp256r1", 24: "secp384r1", 29: "x25519"}


@pytest.fixture
def negotiated_group(tls_context, monkeypatch):
    groups = []

    def record_group(
        _connection, direction, _version, content_type, message_type, data
    ):
        if direction != "write" or content_type != 22 or message_type != 2:
            return

        # Skip the ServerHello header, legacy version, and random.
        offset = 4 + 2 + 32
        # Skip the session ID, cipher suite, compression, and extensions length.
        offset += 1 + data[offset] + 2 + 1 + 2

        while offset < len(data):
            extension, size = struct.unpack_from("!HH", data, offset)
            offset += 4

            # A HelloRetryRequest contains only a group ID in its key_share.
            if extension == 51 and size > 2:
                group = struct.unpack_from("!H", data, offset)[0]
                groups.append(_GROUP_NAMES.get(group, group))
                return

            offset += size

    def take_group():
        assert len(groups) == 1, f"Expected one negotiated group, got {groups!r}"
        return groups.pop()

    monkeypatch.setattr(tls_context, "_msg_callback", record_group)
    return take_group


def _client(tls_server, tls_cert, **kwargs):
    return Client(
        base_url=tls_server,
        cert=tls_cert,
        tls_version="1.3",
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
    tls_server, tls_cert, tls_groups, group, negotiated_group
):
    async with _client(tls_server, tls_cert) as client:
        await client.get("/", tls_groups=tls_groups, http_version="1.1")
        assert negotiated_group() == group


@pytest.mark.parametrize(
    ("tls_groups", "groups"),
    [
        ("P-384:X25519", {"secp384r1", "x25519"}),
        ("P-384:X25519:P-256", {"secp384r1", "x25519", "secp256r1"}),
    ],
)
async def test_tls_groups_server_may_prefer_another_listed_group(
    tls_server, tls_cert, tls_groups, groups, negotiated_group
):
    # The server chooses among the groups offered. OpenSSL 3.0 takes the first one
    # listed, OpenSSL 3.5 takes X25519 or P-256 ahead of P-384.
    async with _client(tls_server, tls_cert) as client:
        await client.get("/", tls_groups=tls_groups, http_version="1.1")
        assert negotiated_group() in groups


async def test_tls_groups_unknown_name_fails(tls_server, tls_cert):
    async with _client(tls_server, tls_cert) as client:
        with pytest.raises(CurlError) as excinfo:
            await client.get("/", tls_groups="NOTAGROUP", http_version="1.1")
        assert excinfo.value.code == 59


async def test_tls_groups_client_default_and_request_override(
    tls_server, tls_cert, backend, negotiated_group
):
    kwargs = {"backend": "threaded"} if backend == "threaded" else {}
    async with _client(tls_server, tls_cert, tls_groups="P-384", **kwargs) as client:
        await client.get("/", http_version="1.1")
        assert negotiated_group() == "secp384r1"

        await client.get("/", http_version="1.1", tls_groups="X25519")
        assert negotiated_group() == "x25519"

        # An empty string drops the client default and hands the choice back.
        await client.get("/", http_version="1.1", tls_groups="")
        assert negotiated_group() != "secp384r1"


async def test_tls_groups_is_not_kept_by_the_next_request(
    tls_server, tls_cert, backend, negotiated_group
):
    kwargs = {"backend": "threaded"} if backend == "threaded" else {}
    async with _client(tls_server, tls_cert, **kwargs) as client:
        for _ in range(10):
            await client.get(
                "/", tls_groups="P-384", http_version="1.1", keep_alive=False
            )
            assert negotiated_group() == "secp384r1"

            await client.get("/", http_version="1.1", keep_alive=False)
            assert negotiated_group() != "secp384r1"


@pytest.mark.parametrize(
    "method", ["request", "get", "head", "post", "put", "patch", "delete", "options"]
)
async def test_tls_groups_reaches_every_method(
    tls_server, tls_cert, method, negotiated_group
):
    async with _client(tls_server, tls_cert) as client:
        if method == "request":
            await client.request("GET", "/", tls_groups="P-384", http_version="1.1")
        else:
            await getattr(client, method)("/", tls_groups="P-384", http_version="1.1")

        assert negotiated_group() == "secp384r1"


async def test_tls_groups_on_http(client):
    response = await client.get("/get", tls_groups="P-384")
    assert response.status_code == 200
