from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from .streaming import LINES_PER_TURN
from .utils import json_loads

_END_OF_LINE = re.compile(rb"\r\n|[\r\n]")


@dataclass(frozen=True)
class ServerSentEvent:
    """A server-sent event assembled from one or more data lines.

    Attributes:
        data (``str``):
            Data lines joined with newlines

        event (``str``):
            Event type

        id (``str``):
            Last event ID the server sent, which can come from an earlier event

        retry (``int``, *optional*):
            Reconnection delay the server asks for, in milliseconds
    """

    data: str
    event: str = "message"
    id: str = ""
    retry: int | None = None

    def json(self) -> Any:
        """Parse the data as JSON."""

        return json_loads(self.data)


async def _event_lines(
    chunks: AsyncIterator[bytes], max_line_bytes: int, read_timeout: float | None
) -> AsyncIterator[bytes]:
    pending = bytearray()
    skip_lf = False
    count = 0

    while True:
        try:
            next_chunk = chunks.__anext__()
            chunk = (
                await next_chunk
                if read_timeout is None
                else await asyncio.wait_for(next_chunk, read_timeout)
            )
        except StopAsyncIteration:
            return

        start = int(skip_lf and chunk.startswith(b"\n"))
        skip_lf = chunk.endswith(b"\r")

        for match in _END_OF_LINE.finditer(chunk, start):
            if len(pending) + match.start() - start > max_line_bytes:
                raise ValueError("SSE line exceeds max_event_bytes")

            pending.extend(chunk[start : match.start()])
            yield bytes(pending)
            pending.clear()
            start = match.end()
            count += 1

            if count == LINES_PER_TURN:
                count = 0
                await asyncio.sleep(0)

        if len(pending) + len(chunk) - start > max_line_bytes:
            raise ValueError("SSE line exceeds max_event_bytes")

        pending.extend(chunk[start:])


async def _parse_events(
    chunks: AsyncIterator[bytes], max_event_bytes: int, read_timeout: float | None
) -> AsyncIterator[ServerSentEvent]:
    first = True
    lines: list[str] = []
    event = ""
    event_id = ""
    retry = None
    data_size = 0

    async for raw in _event_lines(chunks, max_event_bytes, read_timeout):
        if first:
            raw = raw.removeprefix(b"\xef\xbb\xbf")
            first = False

        if not raw:
            if lines:
                yield ServerSentEvent(
                    "\n".join(lines), event or "message", event_id, retry
                )
                lines.clear()
                data_size = 0

            event = ""
            continue

        field, _, value = raw.partition(b":")
        value = value.removeprefix(b" ")

        if field == b"data":
            data_size += len(value) + 1

            if data_size > max_event_bytes:
                raise ValueError("SSE data exceeds max_event_bytes")

            lines.append(value.decode("utf-8", errors="replace"))
        elif field == b"event":
            event = value.decode("utf-8", errors="replace")
        elif field == b"id" and b"\0" not in value:
            event_id = value.decode("utf-8", errors="replace")
        elif field == b"retry" and value.isdigit():
            try:
                retry = int(value)
            except ValueError:
                # Extremely long integer fields can exceed Python's conversion limit.
                pass
