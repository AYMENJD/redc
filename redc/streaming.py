from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable
from threading import Lock

from .codes import HTTPStatus
from .exceptions import HTTPError
from .response import Response
from .utils import Headers


class StreamResponse:
    """An HTTP response whose body is read incrementally."""

    def __init__(
        self, status_code: int, headers: Headers, url: str, transfer: _StreamTransfer
    ):
        self.status_code = status_code
        self.headers = headers
        self.url = url
        self._transfer = transfer

    @property
    def trailers(self) -> Headers | None:
        """Return the final trailers after the body has been consumed."""

        completed = self._transfer.completed

        return completed.trailers if completed is not None else None

    @property
    def completed_response(self) -> Response | None:
        """Return final transfer metadata after the body has been consumed."""

        return self._transfer.completed

    def raise_for_status(self) -> None:
        if 400 <= self.status_code <= 599:
            reason = HTTPStatus.get_description(self.status_code) or "Unknown"
            raise HTTPError(self.status_code, f"{self.status_code}: {reason}")

    def iter_bytes(self) -> AsyncIterator[bytes]:
        """Yield decoded body chunks. A response has a single consumer."""

        return self._transfer.iter_bytes()


class _StreamTransfer:
    def __init__(
        self, max_buffer_bytes: int, resume: Callable[[asyncio.Future[object]], None]
    ):
        self.loop = asyncio.get_running_loop()
        self.changed = asyncio.Event()
        self.lock = Lock()
        self.limit = max_buffer_bytes
        self.chunks: deque[bytes] = deque()
        self.size = 0
        self.paused = False
        self.started = False
        self.closed = False
        self.pending: tuple[int, Headers, str] | None = None
        self.response: StreamResponse | None = None
        self.completed: Response | None = None
        self.task: asyncio.Task[Response]
        self.resume = resume
        self.future: asyncio.Future[object]

    def set_headers(self, status: int, raw_headers: bytes, url: str) -> None:
        headers = Headers.parse_last_header(raw_headers).headers

        with self.lock:
            self.pending = (status, headers, url)

            # Curl may follow a redirect or retry a challenge after this block.
            # In those cases wait for the first delivered body byte or completion.
            if not (300 <= status < 400 or status in (401, 407)):
                self._publish_headers()

    def _publish_headers(self) -> None:
        if self.response is None and self.pending is not None:
            self.response = StreamResponse(*self.pending, self)
            self.loop.call_soon_threadsafe(self.changed.set)

    def write(self, data: bytes) -> bool:
        with self.lock:
            if self.closed:
                return False

            self._publish_headers()

            if self.size and self.size + len(data) > self.limit:
                self.paused = True

                return False

            was_empty = not self.chunks
            self.chunks.append(data)
            self.size += len(data)

            if was_empty:
                self.loop.call_soon_threadsafe(self.changed.set)

            return True

    async def wait_for_headers(self) -> StreamResponse:
        while True:
            with self.lock:
                self.changed.clear()

                if self.response is not None:
                    return self.response

            if self.task.done():
                completed = self.task.result()

                if completed.status_code == -1:
                    completed.raise_for_status()

                return StreamResponse(
                    completed.status_code,
                    completed.headers or Headers(),
                    completed.url,
                    self,
                )

            await self.changed.wait()

    async def iter_bytes(self) -> AsyncIterator[bytes]:
        if self.started:
            raise RuntimeError("The response body has already been consumed")

        if self.closed:
            raise RuntimeError("The response stream is closed")

        self.started = True

        while not self.closed:
            should_resume = False

            with self.lock:
                self.changed.clear()
                chunk = self.chunks.popleft() if self.chunks else None

                if chunk is not None:
                    self.size -= len(chunk)

                    if self.paused and self.size <= self.limit // 2:
                        self.paused = False
                        should_resume = True

            if should_resume:
                self.resume(self.future)

            if chunk is not None:
                yield chunk
            elif self.task.done():
                completed = self.task.result()

                if completed.status_code == -1:
                    completed.raise_for_status()

                self.completed = completed

                return
            else:
                await self.changed.wait()

    async def close(self) -> None:
        with self.lock:
            self.closed = True

        if not self.task.done():
            self.task.cancel()

        await asyncio.gather(self.task, return_exceptions=True)

        with self.lock:
            self.chunks.clear()
            self.size = 0

        self.changed.set()
