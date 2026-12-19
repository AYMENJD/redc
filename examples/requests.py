"""Send query parameters and JSON to an httpbin-compatible server."""

import argparse
import asyncio

from redc import Client


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="An httpbin-compatible server URL")
    args = parser.parse_args()

    async with Client(base_url=args.base_url, raise_for_status=True) as client:
        response = await client.get("/get", params={"language": "Python"})
        print(response.json())

        response = await client.post("/post", json={"name": "RedC"})
        print(response.json())


if __name__ == "__main__":
    asyncio.run(main())
