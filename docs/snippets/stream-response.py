import asyncio

from redc import Client


async def main() -> None:
    url = "https://jsonplaceholder.typicode.com/photos"

    async with Client() as client, client.stream("GET", url) as response:
        response.raise_for_status()
        async for chunk in response.iter_bytes():
            print(len(chunk))


asyncio.run(main())
