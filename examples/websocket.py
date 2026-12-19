"""Send a text message to a WebSocket echo endpoint."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="A ws:// or wss:// echo endpoint")
    parser.add_argument("--message", default="Hello from RedC")
    args = parser.parse_args()

    async with Client() as client:
        async with client.websocket(args.url) as socket:
            await socket.send(args.message)
            print(await asyncio.wait_for(socket.recv(), timeout=10))


if __name__ == "__main__":
    asyncio.run(main())
