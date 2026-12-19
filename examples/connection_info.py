"""Inspect timing and connection reuse across two requests."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    args = parser.parse_args()

    async with Client(raise_for_status=True) as client:
        for _ in range(2):
            response = await client.get(args.url)
            print("HTTP version:", response.http_version)
            print("Elapsed microseconds:", response.elapsed_us)
            print("New connections:", response.new_connections)
            print("Connection ID:", response.connection_id)
            print("Queue microseconds:", response.queue_time_us)


if __name__ == "__main__":
    asyncio.run(main())
