import asyncio
import time

import pytest

from conftest import backend_kwargs

from redc import Client


@pytest.fixture
async def silent_url():
    """A server that reads requests and never answers."""
    writers = []

    async def serve(reader, writer):
        writers.append(writer)
        await reader.read()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    server.close()

    for writer in writers:
        writer.close()

    await server.wait_closed()


@pytest.mark.parametrize("timeouts", [(0.6, 0.2, 0.4), (0.2, 0.4, 0.6), (0.3,) * 3])
async def test_overlapping_timeouts_fire_on_time(silent_url, backend, timeouts):
    async def fetch(timeout):
        start = time.perf_counter()
        response = await client.get(silent_url, timeout=timeout)
        assert response.status_code == -1
        return time.perf_counter() - start

    async with Client(**backend_kwargs(backend)) as client:
        for elapsed, timeout in zip(
            await asyncio.gather(*map(fetch, timeouts)), timeouts
        ):
            assert timeout - 0.02 <= elapsed < timeout + 0.15


async def test_short_timeout_after_a_finished_long_one(recorder, silent_url, backend):
    async with Client(timeout=30, **backend_kwargs(backend)) as client:
        await client.get(recorder.url)

        start = time.perf_counter()
        response = await client.get(silent_url, timeout=0.2)
        assert response.status_code == -1
        assert 0.18 <= time.perf_counter() - start < 0.4
