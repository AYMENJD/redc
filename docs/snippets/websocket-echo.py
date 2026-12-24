import asyncio

from redc import Client


async def main() -> None:
    url = "wss://ws.postman-echo.com/raw"

    async with Client() as client, client.websocket(url) as socket:
        for word in ("hello", "from", "redc"):
            await socket.send(word)
            print(await socket.recv())


asyncio.run(main())
