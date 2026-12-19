"""Read a limited number of events from a server-sent event endpoint."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="An endpoint serving text/event-stream")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    if args.limit < 1:
        parser.error("--limit must be positive")

    async with Client(raise_for_status=True) as client:
        async with client.sse(args.url, read_timeout=30) as events:
            count = 0

            async for event in events:
                print(event.event, event.id, event.data)
                count += 1

                if count >= args.limit:
                    break


if __name__ == "__main__":
    asyncio.run(main())
