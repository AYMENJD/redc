from __future__ import annotations

import asyncio
import select
from contextlib import suppress
from sys import maxsize

from . import redc_ext

# Messages that recv() returns in a row before other tasks get a turn.
_MESSAGES_PER_TURN = 256


class WebSocket:
    """An async WebSocket connection owned by a RedC client.

    Iterate over it with ``async for`` to read messages until the peer closes.
    """

    def __init__(
        self,
        url: str,
        headers: list[str],
        ca: str,
        verify: bool,
        proxy_url: str,
        no_proxy: str | None,
        timeout: tuple[float, float],
        max_message_bytes: int,
        ca_bundle: bytes | None = None,
        pinned_public_key: str | None = None,
        require_ocsp_staple: bool = False,
        tls_version: str = "default",
        tls_version_max: str = "default",
        tls_groups: str = "",
        auth: tuple[str, ...] | str | None = None,
        client_cert: tuple[str, str, str] = ("", "", ""),
        network: tuple[str, str, str, str, str, int, str] = (
            "",
            "",
            "any",
            "",
            "",
            -1,
            "",
        ),
    ):
        native = getattr(redc_ext, "_WebSocketHandle", None)

        if native is None:
            raise RuntimeError("WebSockets need libcurl 7.86.0 or later")

        if max_message_bytes < 1:
            raise ValueError("max_message_bytes must be positive")

        if require_ocsp_staple and not verify:
            raise ValueError("require_ocsp_staple needs certificate verification")

        total, connect = timeout

        if total <= 0 or connect < 0 or connect > total:
            raise ValueError(
                "WebSocket timeout must be (total > 0, 0 <= connect <= total)"
            )

        self._native = native()
        self._native.configure(
            url,
            headers,
            ca,
            verify,
            proxy_url,
            no_proxy,
            max(1, int(total * 1000)),
            int(connect * 1000),
            ca_bundle,
            pinned_public_key or "",
            require_ocsp_staple,
            tls_version,
            tls_version_max,
            tls_groups,
            auth,
            *client_cert,
            *network,
        )
        self._loop = asyncio.get_running_loop()
        self._limit = min(max_message_bytes, maxsize)
        self._read_lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._read_waiter: asyncio.Future[None] | None = None
        self._write_waiter: asyncio.Future[None] | None = None
        self._reading = False
        self._received = 0
        self._closed = False
        self._handshake: asyncio.Task[None] | None = None
        self._fd: int | None = None

    async def _connect(self) -> None:
        self._handshake = asyncio.create_task(asyncio.to_thread(self._native.connect))
        await asyncio.shield(self._handshake)
        self._check_open()
        self._fd = self._native.socket()

    def _check_open(self) -> None:
        if self._closed:
            raise ConnectionError("WebSocket is closed")

    async def _poll_socket(self, fd: int, *, write: bool) -> None:
        # Proactor loops do not expose descriptor readiness callbacks.
        inputs, outputs = ([], [fd]) if write else ([fd], [])
        await asyncio.to_thread(select.select, inputs, outputs, [], 0.1)
        self._check_open()

    def _stop_reading(self) -> None:
        if self._reading:
            fd = self._fd
            assert fd is not None
            self._loop.remove_reader(fd)
            self._reading = False

    def _on_readable(self) -> None:
        ready = self._read_waiter

        if ready is None:
            # Leave unread data for recv() and avoid repeatedly waking while idle.
            self._stop_reading()
        elif not ready.done():
            ready.set_result(None)

    async def _wait_readable(self) -> None:
        self._check_open()

        if not self._reading:
            fd = self._fd
            assert fd is not None

            try:
                self._loop.add_reader(fd, self._on_readable)
            except NotImplementedError:
                await self._poll_socket(fd, write=False)

                return

            self._reading = True

        ready = self._loop.create_future()
        self._read_waiter = ready

        try:
            await ready
            self._check_open()
        finally:
            self._read_waiter = None

    async def _wait_writable(self) -> None:
        self._check_open()
        fd = self._fd
        assert fd is not None
        ready = self._loop.create_future()

        def wake() -> None:
            if not ready.done():
                ready.set_result(None)

        try:
            self._loop.add_writer(fd, wake)
        except NotImplementedError:
            await self._poll_socket(fd, write=True)

            return

        self._write_waiter = ready

        try:
            await ready
            self._check_open()
        finally:
            if self._write_waiter is not None:
                self._write_waiter = None
                self._loop.remove_writer(fd)

    async def _send_remaining(
        self, data: bytes, kind: int, progress: tuple[int, bool]
    ) -> None:
        offset = 0

        while True:
            sent, again = progress
            offset += sent

            if again or not sent:
                await self._wait_writable()

            progress = self._native.send(data, offset, kind)

            if progress is None:
                return

    async def _send(self, data: bytes, kind: int) -> None:
        progress = self._native.send(data, 0, kind)

        if progress is not None:
            await self._send_remaining(data, kind, progress)

    async def send(self, message: str | bytes) -> None:
        """Send one text or binary message."""

        if type(message) is bytes:
            data, kind = message, 1
        elif isinstance(message, str):
            data, kind = message.encode("utf-8"), 0
        elif isinstance(message, bytes):
            data, kind = message, 1
        else:
            raise TypeError("message must be str or bytes")

        if len(data) > self._limit:
            raise ValueError("WebSocket message exceeds max_message_bytes")

        await self._write_lock.acquire()

        try:
            self._check_open()

            try:
                progress = self._native.send(data, 0, kind)

                if progress is not None:
                    await self._send_remaining(data, kind, progress)
            except BaseException:
                self._close_socket()
                raise
        finally:
            self._write_lock.release()

    async def recv(self) -> str | bytes | None:
        """Read one message, or return None after a peer close frame."""

        await self._read_lock.acquire()

        try:
            if self._closed:
                return None

            try:
                self._received += 1

                if self._received > _MESSAGES_PER_TURN:
                    self._received = 1
                    await asyncio.sleep(0)
                    self._check_open()

                value = self._native.recv(self._limit)

                while value is None or value is False:
                    self._received = 1

                    if value is None:
                        await self._wait_readable()
                    else:
                        await asyncio.sleep(0)
                        self._check_open()

                    value = self._native.recv(self._limit)

                if type(value) is bytes or type(value) is str:
                    return value

                if value is True:
                    await self.aclose(b"\x03\xf1")  # 1009, message too big
                    raise ValueError("WebSocket message exceeds max_message_bytes")

                await self.aclose(value[0])

                return None
            except BaseException:
                self._close_socket()
                raise
        finally:
            self._read_lock.release()

    def __aiter__(self) -> WebSocket:
        return self

    async def __anext__(self) -> str | bytes:
        message = await self.recv()

        if message is None:
            raise StopAsyncIteration

        return message

    def _close_socket(self) -> None:
        if self._closed:
            return

        self._closed = True
        self._stop_reading()

        if self._write_waiter is not None:
            fd = self._fd
            assert fd is not None
            self._loop.remove_writer(fd)

        for ready in (self._read_waiter, self._write_waiter):
            if ready is not None and not ready.done():
                ready.set_result(None)

        self._read_waiter = None
        self._write_waiter = None
        self._native.close()

    async def aclose(self, payload: bytes = b"\x03\xe8") -> None:
        """Send a close frame if connected and release the socket."""

        async with self._close_lock:
            if self._closed:
                return

            if self._fd is None and self._handshake is not None:
                self._native.interrupt()
                await asyncio.gather(
                    asyncio.shield(self._handshake), return_exceptions=True
                )

            try:
                if self._fd is not None and not self._write_lock.locked():
                    async with self._write_lock:
                        with suppress(
                            RuntimeError, ConnectionError, asyncio.TimeoutError
                        ):
                            await asyncio.wait_for(self._send(payload, 2), 1.0)
            finally:
                self._close_socket()
