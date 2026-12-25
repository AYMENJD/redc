import asyncio

from redc import Client


async def test_connection_fields_on_failed_transfer(backend):
    async with Client(backend="asyncio" if backend == "async" else backend) as client:
        response = await client.get("http://127.0.0.1:1/")

    assert response.status_code == -1
    assert isinstance(response.new_connections, int)
    assert response.new_connections >= 0
    assert isinstance(response.connection_id, int)
    assert response.connection_id >= -1
    assert isinstance(response.queue_time_us, int)
    assert response.queue_time_us >= 0
    assert response.queue_time == response.queue_time_us / 1_000_000


async def test_connection_fields_without_network_connection(tmp_path, backend):
    path = tmp_path / "body.txt"
    path.write_bytes(b"hello")

    async with Client(
        backend="asyncio" if backend == "async" else backend, allow_file_urls=True
    ) as client:
        response = await client.get(path.as_uri())

    assert response.content == b"hello"
    assert response.new_connections == 0
    assert isinstance(response.connection_id, int)
    assert response.connection_id >= -1
    assert response.queue_time_us >= 0


async def test_queue_time_when_waiting_for_connection(backend):
    started = asyncio.Event()
    release = asyncio.Event()

    async def serve(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            started.set()
            await release.wait()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            backend="asyncio" if backend == "async" else backend,
            http_version="1.1",
            max_total_connections=1,
            max_host_connections=1,
            raise_for_status=True,
        ) as client:
            first = asyncio.create_task(client.get(f"http://127.0.0.1:{port}/"))
            second = None

            try:
                await asyncio.wait_for(started.wait(), 2)
                second = asyncio.create_task(client.get(f"http://127.0.0.1:{port}/"))
                await asyncio.sleep(0.03)
                assert not second.done()
                release.set()
                _, queued = await asyncio.wait_for(asyncio.gather(first, second), 2)
            finally:
                release.set()
                tasks = [first] if second is None else [first, second]

                for task in tasks:
                    task.cancel()

                await asyncio.gather(*tasks, return_exceptions=True)

    assert queued.queue_time_us > 0
    assert queued.queue_time_us <= queued.elapsed_us
    assert queued.new_connections == 1
    assert queued.connection_id >= 0
