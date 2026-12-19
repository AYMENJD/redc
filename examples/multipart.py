"""Upload two files under the same multipart field name."""

import argparse
import asyncio
from pathlib import Path

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="An endpoint accepting multipart POST uploads")
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()

    async with Client(raise_for_status=True) as client:
        with args.first.open("rb") as first, args.second.open("rb") as second:
            response = await client.post(
                args.url,
                files=[
                    ("files", (args.first.name, first, "application/octet-stream")),
                    ("files", (args.second.name, second, "application/octet-stream")),
                ],
            )

        print(response.status_code)


if __name__ == "__main__":
    asyncio.run(main())
