"""Fetch URLs concurrently while sharing a connection pool."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("urls", nargs="+")
    parser.add_argument("--concurrency", type=int, default=16)
    args = parser.parse_args()

    if args.concurrency < 1:
        parser.error("--concurrency must be positive")

    semaphore = asyncio.Semaphore(args.concurrency)

    async with Client(raise_for_status=True) as client:

        async def fetch(url: str) -> None:
            async with semaphore:
                response = await client.get(url)
                print(response.status_code, response.url, len(response.content))

        tasks = [asyncio.create_task(fetch(url)) for url in args.urls]

        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()

            await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main())
