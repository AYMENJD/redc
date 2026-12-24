from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterable, Callable
from dataclasses import dataclass
from threading import Lock

from .redc_ext import _READFUNC_PAUSE


@dataclass(frozen=True)
class AsyncBody:
    """A one-shot async iterable of bytes, optionally with a known total length.

    Args:
        chunks (``AsyncIterable[bytes]``):
            Yields the body

        length (``int``, *optional*):
            Exact size of the body in bytes. Without it, HTTP/1.1 uses chunked encoding.
            Default is ``None``

        max_buffer_bytes (``int``, *optional*):
            Amount of queued data that pauses the iterable. Default is ``262144`` (256 KiB)
    """

    chunks: AsyncIterable[bytes]
    length: int | None = None
    max_buffer_bytes: int = 262144

    def __post_init__(self) -> None:
        if self.length is not None and (
            type(self.length) is not int or self.length < 0
        ):
            raise ValueError("length must be a nonnegative integer")

        if type(self.max_buffer_bytes) is not int or self.max_buffer_bytes <= 0:
            raise ValueError("max_buffer_bytes must be a positive integer")


class _UploadTransfer:
    def __init__(self, body: AsyncBody):
        self.body = body
        self.loop = asyncio.get_running_loop()
        self.lock = Lock()
        self.available = asyncio.Event()
        self.chunks: deque[memoryview] = deque()
        self.size = 0
        self.paused = False
        self.finished = False
        self.stopped = False
        self.error: BaseException | None = None

    def _bind_upload_future(self, future: asyncio.Future[object]) -> None:
        self.future = future

    def readinto(self, destination: memoryview) -> int:
        with self.lock:
            if self.error is not None:
                raise self.error

            if self.chunks:
                chunk = self.chunks[0]
                length = min(len(chunk), len(destination))
                destination[:length] = chunk[:length]

                if length == len(chunk):
                    self.chunks.popleft()
                else:
                    self.chunks[0] = chunk[length:]

                was_full = self.size >= self.body.max_buffer_bytes
                self.size -= length

                if was_full and self.size < self.body.max_buffer_bytes:
                    self.loop.call_soon_threadsafe(self.available.set)

                return length

            if self.finished or self.stopped:
                return 0

            self.paused = True

            return _READFUNC_PAUSE

    async def produce(self, resume: Callable[[], None]) -> None:
        total = 0
        tail = b""

        try:
            iterator = aiter(self.body.chunks)

            try:
                async for chunk in iterator:
                    if not isinstance(chunk, bytes):
                        raise TypeError("AsyncBody must yield bytes")

                    if not chunk:
                        await asyncio.sleep(0)
                        continue

                    total += len(chunk)

                    if self.body.length is not None:
                        if total > self.body.length:
                            raise ValueError(
                                "AsyncBody yielded more bytes than its declared length"
                            )

                        if total == self.body.length:
                            tail = chunk
                            continue

                    await self._put(chunk, resume)

                if self.body.length is not None and total != self.body.length:
                    raise ValueError(
                        "AsyncBody yielded fewer bytes than its declared length"
                    )

                if tail:
                    await self._put(tail, resume)
            finally:
                close = getattr(iterator, "aclose", None)

                if close is not None:
                    await close()
        except (Exception, asyncio.CancelledError) as error:
            if self.stopped:
                raise

            with self.lock:
                self.error = error

        with self.lock:
            self.finished = True
            paused = self.paused
            self.paused = False

        if paused:
            resume()

    async def _put(self, chunk: bytes, resume: Callable[[], None]) -> None:
        while True:
            with self.lock:
                self.available.clear()

                if self.size < self.body.max_buffer_bytes:
                    self.chunks.append(memoryview(chunk))
                    self.size += len(chunk)
                    paused = self.paused
                    self.paused = False
                    break

            await self.available.wait()

        if paused:
            resume()

    async def stop(self, task: asyncio.Task[None]) -> None:
        self.stopped = True

        if not task.done():
            task.cancel()

        await asyncio.gather(task, return_exceptions=True)


class _SizedUploadTransfer(_UploadTransfer):
    def __len__(self) -> int:
        length = self.body.length
        assert length is not None

        return length
