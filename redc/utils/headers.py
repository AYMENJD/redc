from __future__ import annotations

import re
from typing import Any

LINK_SPLITTER = re.compile(r",(?=\s*<)")
LINK_MATCHER = re.compile(r"\s*<([^>]+)>\s*(.*)")
PARAM_MATCHER = re.compile(r';\s*([a-zA-Z0-9\-\*]+)\s*=\s*(?:"([^"]*)"|([^,;]*))')


def check_key_dict(key: str, data: dict[str, Any]) -> bool:
    key = key.lower()
    for k in data.keys():
        if key == k.lower():
            return True

    return False


def parse_link_header(header: str | None) -> list[dict[str, str]] | None:
    if not header:
        return None

    links = []

    for part in LINK_SPLITTER.split(header):
        link = LINK_MATCHER.match(part)
        if not link:
            continue

        data = {"url": link.group(1)}

        for p in PARAM_MATCHER.finditer(link.group(2)):
            key = p.group(1).lower()
            value = p.group(2) if p.group(2) is not None else p.group(3)

            data[key] = value

        links.append(data)

    return links


NON_COMBINABLE_HEADERS = {
    "set-cookie",
    "www-authenticate",
    "proxy-authenticate",
}


class Headers(dict):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.update(*args, **kwargs)

    def __setitem__(self, key: str, value: str | None) -> None:
        super().__setitem__(key.lower(), value)

    def add(self, key: str, value: str | None) -> None:
        """Add a header, combining it with any existing value for the same name"""
        key = key.lower()

        if key in self:
            if key in NON_COMBINABLE_HEADERS:
                current = super().__getitem__(key)

                if isinstance(current, list):
                    current.append(value)
                else:
                    current = [current, value]

                super().__setitem__(key, current)
                return

            value = f"{super().__getitem__(key)}, {value}"

        super().__setitem__(key, value)

    def __getitem__(self, key: str) -> str | list[str] | None:
        return super().__getitem__(key.lower())

    def __delitem__(self, key: str) -> None:
        super().__delitem__(key.lower())

    def __contains__(self, key: Any) -> bool:
        return super().__contains__(key.lower())

    def get(self, key: str, default: Any = None) -> Any:
        return super().get(key.lower(), default)

    def pop(self, key: str, default: Any = None) -> Any:
        return super().pop(key.lower(), default)

    def setdefault(self, key: str, default: Any = None) -> Any:
        return super().setdefault(key.lower(), default)

    def copy(self) -> Headers:
        """Return a copy that keeps ignoring the case of names"""
        copied = Headers()
        dict.update(copied, self)

        return copied

    def __or__(self, other: Any) -> Headers:
        if not isinstance(other, dict):
            return NotImplemented

        merged = self.copy()
        merged.update(other)

        return merged

    def __ror__(self, other: Any) -> Headers:
        if not isinstance(other, dict):
            return NotImplemented

        merged = Headers(other)
        merged.update(self)

        return merged

    def __ior__(self, other: Any) -> Headers:
        self.update(other)

        return self

    def update(self, *args: Any, **kwargs: Any) -> None:
        if args:
            if len(args) > 1:
                raise TypeError(f"update expected at most 1 arguments, got {len(args)}")
            other = args[0]
            if isinstance(other, dict):
                for key, value in other.items():
                    self[key] = value
            elif hasattr(other, "__iter__"):
                for key, value in other:
                    self[key] = value
            else:
                raise TypeError(f"'dict' object expected, got {type(other).__name__}")
        for key, value in kwargs.items():
            self[key] = value

    @staticmethod
    def split_trailers(raw_headers: bytes) -> tuple[bytes, bytes]:
        """Split a raw header block into (final response headers, trailers received after its body)"""
        blocks = raw_headers.split(b"\r\n\r\n")
        final = 0
        for i, block in enumerate(blocks):
            if block.startswith(b"HTTP/"):
                final = i

        if any(block.strip() for block in blocks[final + 1 :]):
            return blocks[final] + b"\r\n\r\n", b"\r\n".join(blocks[final + 1 :])

        return raw_headers, b""

    @staticmethod
    def parse_trailers(raw_trailers: bytes) -> Headers:
        """Parse trailer lines (``name: value``) the same way response headers are parsed"""
        headers = Headers()

        for line in raw_trailers.decode("iso-8859-1").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers.add(k, v.strip())

        return headers

    @staticmethod
    def parse_history(raw_headers: bytes) -> list[History]:
        text = raw_headers.decode("iso-8859-1")
        blocks = text.split("\r\n\r\n")

        history = []

        for block in blocks:
            if not block.strip():
                continue

            lines = block.splitlines()
            if not lines:
                continue

            status_line = lines[0]
            # trailers of a finished response arrive as their own block
            if not status_line.startswith("HTTP/"):
                continue

            parts = status_line.split(" ", 2)
            if len(parts) < 2:
                continue

            http_version = parts[0].replace("HTTP/", "")
            try:
                status_code = int(parts[1])
            except ValueError:
                continue

            headers = Headers()
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.add(k, v.strip())

            history.append(
                History(
                    url=headers.get("location"),
                    http_version=http_version,
                    headers=headers,
                    status_code=status_code,
                )
            )

        return history

    @staticmethod
    def parse_last_header(raw_headers: bytes) -> History:
        text = raw_headers.decode("iso-8859-1")
        blocks = text.split("\r\n\r\n")

        block = None
        for b in reversed(blocks):
            if b.strip():
                block = b
                break

        if block is None:
            return History(url=None, http_version="", headers=Headers(), status_code=0)

        lines = block.splitlines()
        if not lines:
            return History(url=None, http_version="", headers=Headers(), status_code=0)

        status_line = lines[0]
        parts = status_line.split(" ", 2)
        http_version = parts[0].replace("HTTP/", "") if len(parts) >= 1 else ""
        try:
            status_code = int(parts[1]) if len(parts) >= 2 else 0
        except ValueError:
            status_code = 0

        headers = Headers()
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers.add(k, v.strip())

        return History(
            url=headers.get("location"),
            http_version=http_version,
            headers=headers,
            status_code=status_code,
        )


class History:
    __slots__ = ("url", "http_version", "headers", "status_code")

    def __init__(
        self,
        *,
        url: str | None,
        http_version: str,
        headers: Headers,
        status_code: int,
    ) -> None:
        self.url = url
        self.http_version = http_version
        self.headers = headers
        self.status_code = status_code

    def __repr__(self) -> str:
        return (
            f"<History [{self.status_code}] HTTP/{self.http_version} url={self.url!r}>"
        )
