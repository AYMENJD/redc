import asyncio

from redc import Client


async def main() -> None:
    url = "https://httpcan.org/sse/5"

    async with Client() as client, client.sse(url) as events:
        async for event in events:
            print(event.event, event.data)


asyncio.run(main())
