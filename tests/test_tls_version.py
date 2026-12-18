from pathlib import Path

import pytest

from redc import Client
from redc.exceptions import SslInvalidcertstatusError


def test_tls_version_rejects_unknown():
    with pytest.raises(AssertionError):
        Client(tls_version="nope")


def test_tls_version_min_above_max():
    with pytest.raises(ValueError):
        Client(tls_version="1.3", tls_version_max="1.2")


async def test_tls_version_request_min_above_max(client):
    with pytest.raises(ValueError):
        await client.get("/get", tls_version="1.3", tls_version_max="1.2")


async def test_tls_version_on_http(client):
    response = await client.get("/get", tls_version="1.2", tls_version_max="1.3")
    assert response.status_code == 200


async def test_tls_version_client_default(server_url, backend):
    kwargs = {"backend": "threaded"} if backend == "threaded" else {}
    async with Client(
        base_url=server_url,
        tls_version="1.2",
        raise_for_status=True,
        **kwargs,
    ) as c:
        response = await c.get("/get")
        assert response.status_code == 200


async def test_ca_bundle_pem(tls_server, tls_cert, backend):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        ca_bundle=Path(tls_cert).read_bytes(),
        raise_for_status=True,
    ) as client:
        assert (await client.get(tls_server)).status_code == 200


async def test_pinned_public_key(tls_server, tls_cert, backend):
    backend = "asyncio" if backend == "async" else backend

    for key, expected in (
        ("sha256//bvF6hPaxhJ/jybvWJu1rLOLVXaSTfQDegU/Ey0jzQuU=", 0),
        ("sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 90),
    ):
        async with Client(
            backend=backend,
            pinned_public_key=key,
            cert=tls_cert,
            http_version="1.1",
        ) as client:
            assert (await client.get(tls_server)).curl_code == expected


async def test_required_ocsp_rejects_missing_staple(tls_server, tls_cert, backend):
    async with Client(
        backend="asyncio" if backend == "async" else backend,
        cert=tls_cert,
        http_version="1.1",
        require_ocsp_staple=True,
        raise_for_status=True,
    ) as client:
        with pytest.raises(SslInvalidcertstatusError, match="OCSP"):
            await client.get(tls_server)
