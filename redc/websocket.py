from __future__ import annotations

import asyncio
import select
from contextlib import suppress

from . import redc_ext


class WebSocket:
    """An async WebSocket connection owned by a RedC client."""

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
        )
        self._loop = asyncio.get_running_loop()
        self._limit = max_message_bytes
        self._read_lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._waiters: dict[bool, tuple[int, asyncio.Future[None]]] = {}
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

    async def _ready(self, write: bool) -> None:
        self._check_open()
        fd = self._fd
        assert fd is not None
        ready = self._loop.create_future()
        add = self._loop.add_writer if write else self._loop.add_reader

        def wake() -> None:
            if not ready.done():
                ready.set_result(None)

        try:
            add(fd, wake)
        except NotImplementedError:
            # Proactor loops do not expose descriptor readiness callbacks.
            inputs, outputs = ([], [fd]) if write else ([fd], [])
            await asyncio.to_thread(select.select, inputs, outputs, [], 0.1)
            self._check_open()

            return

        self._waiters[write] = (fd, ready)

        try:
            await ready
            self._check_open()
        finally:
            if self._waiters.pop(write, None) is not None:
                remove = self._loop.remove_writer if write else self._loop.remove_reader
                remove(fd)

    async def _send(self, data: bytes, kind: int) -> None:
        offset = 0

        while True:
            sent, again = self._native.send(data, offset, kind)
            offset += sent

            if not again and offset == len(data):
                return

            if again or not sent:
                await self._ready(write=True)

    async def send(self, message: str | bytes) -> None:
        """Send one text or binary message."""

        if isinstance(message, str):
            data, kind = message.encode("utf-8"), 0
        elif isinstance(message, bytes):
            data, kind = message, 1
        else:
            raise TypeError("message must be str or bytes")

        if len(data) > self._limit:
            raise ValueError("WebSocket message exceeds max_message_bytes")

        async with self._write_lock:
            self._check_open()

            try:
                await self._send(data, kind)
            except BaseException:
                self._close_socket()
                raise

    async def recv(self) -> str | bytes | None:
        """Read one message, or return None after a peer close frame."""

        async with self._read_lock:
            if self._closed:
                return None

            data = bytearray()
            close_payload = bytearray()
            text = False

            try:
                while True:
                    frame = self._native.recv()

                    if frame is None:
                        await self._ready(write=False)
                        continue

                    payload, kind, final = frame

                    if kind == 2:
                        close_payload.extend(payload)

                        if final:
                            await self.aclose(bytes(close_payload))

                            return None
                    elif kind != 3:
                        if not data:
                            text = kind == 0

                        if len(data) + len(payload) > self._limit:
                            await self.aclose(b"\x03\xf1")  # 1009, message too big
                            raise ValueError(
                                "WebSocket message exceeds max_message_bytes"
                            )

                        data.extend(payload)

                        if final:
                            return data.decode("utf-8") if text else bytes(data)
            except BaseException:
                self._close_socket()
                raise

    def _close_socket(self) -> None:
        self._closed = True

        for write, (fd, ready) in self._waiters.items():
            remove = self._loop.remove_writer if write else self._loop.remove_reader
            remove(fd)

            if not ready.done():
                ready.set_result(None)

        self._waiters.clear()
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
