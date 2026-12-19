"""Upload a file with an async producer reading up to 64 KiB at a time."""

import argparse
import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import BinaryIO

from redc import AsyncBody, Client


async def chunks(source: BinaryIO) -> AsyncIterator[bytes]:
    while chunk := await asyncio.to_thread(source.read, 64 * 1024):
        yield chunk


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="An endpoint accepting PUT uploads")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()

    async with Client(raise_for_status=True) as client:
        with args.path.open("rb") as source:
            # Leave length unknown so a file size change cannot invalidate it.
            response = await client.put(args.url, data=AsyncBody(chunks(source)))

        print(response.status_code, response.upload_size)


if __name__ == "__main__":
    asyncio.run(main())
