import asyncio

from redc import Client


async def main() -> None:
    url = "https://example.com/"

    async with Client() as client:
        response = await client.get(url)
        response.raise_for_status()
        print(response.status_code)


if __name__ == "__main__":
    asyncio.run(main())
