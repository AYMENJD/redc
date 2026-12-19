"""Consume a response incrementally without retaining its whole body."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    args = parser.parse_args()

    async with Client(raise_for_status=True) as client:
        async with client.stream("GET", args.url) as response:
            size = 0

            async for chunk in response.iter_bytes():
                size += len(chunk)

            print("Received bytes:", size)
            print("Trailers:", response.trailers)


if __name__ == "__main__":
    asyncio.run(main())
