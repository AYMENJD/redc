"""Parse and edit a URL without making a network request."""

import argparse

from redc import CurlURL


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    args = parser.parse_args()
    url = CurlURL(args.url)

    print("Host:", url.host)
    print("Path:", url.path)

    url.fragment = None
    print("Without fragment:", str(url))


if __name__ == "__main__":
    main()
