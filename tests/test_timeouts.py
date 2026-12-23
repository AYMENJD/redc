import pytest

from redc import Client
from redc.exceptions import OperationTimedoutError


@pytest.mark.parametrize("timeout", [0.2, 0.0001, (0.2, 0.2)])
async def test_timeout(client, timeout):
    with pytest.raises(OperationTimedoutError):
        await client.get("/delay/1", timeout=timeout)


async def test_inherit_numeric_timeout(server_url, backend):
    async with Client(
        base_url=server_url,
        backend="asyncio" if backend == "async" else backend,
        timeout=0.2,
        raise_for_status=True,
    ) as client:
        with pytest.raises(OperationTimedoutError):
            await client.get("/delay/1", timeout=None)

        response = await client.get("/delay/1", timeout=3)

    assert response.status_code == 200
