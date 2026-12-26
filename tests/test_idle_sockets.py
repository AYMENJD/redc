import asyncio
import gc
import sys

import pytest

from redc import Client

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="needs the selector's map of file descriptors"
)


def watched():
    """File descriptors on the loop that belong to clients."""
    selector = getattr(asyncio.get_running_loop(), "_selector", None)

    if selector is None:
        pytest.skip("this loop does not list its file descriptors")

    return {
        key.fd
        for key in selector.get_map().values()
        if any("nb_func" in repr(handle) for handle in key.data if handle)
    }


@pytest.fixture
async def errors():
    loop = asyncio.get_running_loop()
    seen = []
    gc.collect()  # connections of earlier tests can report errors when collected
    loop.set_exception_handler(lambda _, context: seen.append(context))
    yield seen
    loop.set_exception_handler(None)
    assert seen == []


@pytest.fixture
async def client():
    async with Client(backend="asyncio", http_version="1.1") as client:
        yield client


async def test_idle_connection_stays_watched(client, recorder, errors):
    for _ in range(3):
        await client.get(recorder.url)
        assert len(watched()) == 1

    assert len(recorder.writers) == 1

    await client.close()
    assert watched() == set()


async def test_idle_connection_closed_by_the_server(client, recorder, errors):
    await client.get(recorder.url)
    recorder.writers[0].close()

    for _ in range(100):
        if not watched():
            break
        await asyncio.sleep(0.01)

    assert watched() == set()

    response = await client.get(recorder.url)
    assert response.status_code == 200
    assert len(recorder.writers) == 2


async def test_closed_connections_free_their_descriptors(client, recorder, errors):
    # Every connection gets the descriptor the last one had.
    for _ in range(30):
        response = await client.get(recorder.url, keep_alive=False)
        assert response.status_code == 200

    responses = await asyncio.gather(
        *[client.get(recorder.url, keep_alive=bool(i % 2)) for i in range(40)]
    )
    assert {response.status_code for response in responses} == {200}

    for _ in range(3):
        await client.get(recorder.url, keep_alive=False)

    await client.close()
    assert watched() == set()


async def test_dropped_client_leaves_the_loop(recorder, errors):
    client = Client(backend="asyncio", http_version="1.1")
    await client.get(recorder.url)
    assert len(watched()) == 1

    del client
    gc.collect()
    assert watched() == set()


def test_client_can_outlive_its_loop(capfd):
    async def main():
        async def serve(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            await reader.read()
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        client = Client(backend="asyncio", http_version="1.1")
        await client.get(f"http://127.0.0.1:{port}")
        return client

    client = asyncio.run(main())
    del client
    gc.collect()
    assert "Error" not in capfd.readouterr().err
