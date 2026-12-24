import asyncio

from redc import Client

API = "https://jsonplaceholder.typicode.com"


async def main() -> None:
    paths = [f"/posts/{n}" for n in range(1, 9)]

    async with Client(base_url=API) as client:
        posts = await asyncio.gather(*map(client.get, paths))
        for post in posts:
            print(post.json()["title"])


asyncio.run(main())
