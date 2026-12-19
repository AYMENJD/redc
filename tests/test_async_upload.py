import asyncio

import pytest

from redc import AsyncBody, Client


@pytest.mark.parametrize("known", [False, True])
async def test_async_upload_pause_resume(client, known):
    async def chunks():
        for item in (b"some ", b"", b"payload"):
            await asyncio.sleep(0.02)
            yield item

    response = await client.put(
        "/put",
        data=AsyncBody(chunks(), length=12 if known else None, max_buffer_bytes=4),
    )
    assert response.json()["data"] == "some payload"


@pytest.mark.parametrize("length", [0, 1, 5])
async def test_async_upload_rejects_bad_length(client, length):
    async def chunks():
        yield b"abc"

    with pytest.raises(ValueError, match="declared length"):
        await client.put("/put", data=AsyncBody(chunks(), length=length))


async def test_cancel_upload_closes_producer(client):
    started = asyncio.Event()
    closed = asyncio.Event()

    async def chunks():
        try:
            started.set()
            await asyncio.Future()
            yield b""
        finally:
            closed.set()

    task = asyncio.create_task(client.put("/put", data=AsyncBody(chunks())))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task

    assert closed.is_set()
    assert (await client.get("/get")).status_code == 200


async def test_async_upload_preserves_connection_diagnostics(server_url, backend):
    async def chunks():
        yield b"first "
        await asyncio.sleep(0)
        yield b"second"

    async with Client(
        base_url=server_url,
        backend="asyncio" if backend == "async" else backend,
        http_version="1.1",
    ) as client:
        response = await client.put("/put", data=AsyncBody(chunks(), length=12))

    assert response.json()["data"] == "first second"
    assert response.new_connections == 1
    assert response.connection_id >= 0
    assert response.queue_time_us >= 0
