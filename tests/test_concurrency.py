import asyncio

from redc import Client


async def test_concurrent_requests(client):
    async def req():
        r = await client.get("/get")
        return r.status_code

    results = await asyncio.gather(*(req() for _ in range(100)))
    assert all(code == 200 for code in results)


async def test_new_request_starts_while_another_is_idle():
    waiting = asyncio.Event()
    release = asyncio.Event()

    async def handle(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")

            if request.startswith(b"GET /held "):
                waiting.set()
                await release.wait()

            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await writer.drain()
        finally:
            writer.close()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]

        async with Client(
            base_url=f"http://127.0.0.1:{port}", http_version="1.1"
        ) as client:
            held = asyncio.create_task(client.get("/held"))

            try:
                await asyncio.wait_for(waiting.wait(), 2)
                assert (
                    await asyncio.wait_for(client.get("/quick"), 2)
                ).status_code == 200
            finally:
                release.set()
                await held
