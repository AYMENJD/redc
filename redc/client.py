from __future__ import annotations

import asyncio
import re
import sys
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from os import PathLike, fspath
from types import TracebackType
from typing import Any, BinaryIO, Callable, Literal, overload
from urllib.parse import urlsplit

import trustifi

import redc

from .callbacks import ProgressCallback, StreamCallback
from .redc_ext import RedC
from .response import Response
from .sse import ServerSentEvent, _parse_events
from .streaming import StreamResponse, _StreamTransfer
from .upload import AsyncBody, _SizedUploadTransfer, _UploadTransfer
from .utils import Headers, json_dumps, parse_base_url
from .websocket import WebSocket

if sys.version_info >= (3, 12):
    from inspect import markcoroutinefunction
else:

    def markcoroutinefunction(func):
        return func


_SSL_VERSIONS = ("default", "1.0", "1.1", "1.2", "1.3")
_SSL_RANK = {"1.0": 1, "1.1": 2, "1.2": 3, "1.3": 4}
_HTTP_VERSIONS = ("auto", "1", "1.1", "2", "3", "2-prior-knowledge")
_IP_VERSIONS = ("any", "4", "6")
_PROACTOR_EVENT_LOOP = getattr(asyncio, "ProactorEventLoop", ())
_METHODS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"))
_BODY_METHODS = frozenset(("POST", "PUT", "PATCH"))

# Above this size libcurl sends "Expect: 100-continue" and waits a second for
# servers that never answer it. A str can take four bytes per character.
_MAX_PLAIN_BODY = 1024 * 1024 // 4
_NO_EXPECT = ("expect",)
_NO_TYPE = ("content-type",)
_NO_EXPECT_OR_TYPE = ("expect", "content-type")

_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def _check_type(
    name: str,
    value: Any,
    kind: type | tuple[type, ...],
    label: str,
    optional: bool = False,
) -> None:
    if not isinstance(value, kind) and not (optional and value is None):
        raise TypeError(f"{name} must be {label}")


def _check_method(method: str) -> str:
    if not isinstance(method, str):
        raise TypeError("method must be string")

    if not _METHOD.fullmatch(method):
        raise ValueError("method must be a valid HTTP method name")

    # Methods are case-sensitive, so only fix the ones that are always uppercase.
    known = method.upper()

    return known if known in _METHODS else method


def _check_body(data: Any) -> Any:
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)

    if not isinstance(data, (dict, list, tuple)) and not hasattr(data, "readinto"):
        raise TypeError(
            "data must be a dict, a list of pairs, bytes, str, "
            f"or a binary file object, not {type(data).__name__}"
        )

    return data


def _normalize_headers(headers: Any, defaults: bool = False) -> dict[str, Any]:
    if not isinstance(headers, dict):
        raise TypeError("headers must be a dict")

    normalized = {}

    for name, value in headers.items():
        if isinstance(name, bytes):
            name = name.decode("latin-1")
        elif not isinstance(name, str):
            raise TypeError(
                f"header name must be str or bytes, got {type(name).__name__}"
            )

        name = name.strip().lower()

        if not name:
            raise ValueError("header name cannot be empty")

        if isinstance(value, bytes):
            value = value.decode("latin-1")
        elif value is not None and not isinstance(value, str) and not defaults:
            raise TypeError(
                f"header value for '{name}' must be str or bytes, "
                f"got {type(value).__name__}"
            )

        normalized[name] = value

    return normalized


def _check_tls_version(name: str, value: str) -> None:
    _check_type(name, value, str, "string")

    if value not in _SSL_VERSIONS:
        raise ValueError(f"{name} must be one of 'default', '1.0', '1.1', '1.2', '1.3'")


def _check_tls_range(tls_version: str, tls_version_max: str) -> None:
    if tls_version == "default" or tls_version_max == "default":
        return
    if _SSL_RANK[tls_version] > _SSL_RANK[tls_version_max]:
        raise ValueError("tls_version must be less than or equal to tls_version_max")


def _check_http_version(value: str) -> None:
    _check_type("http_version", value, str, "string")

    if value not in _HTTP_VERSIONS:
        raise ValueError(
            "http_version must be one of 'auto', '1', '1.1', '2', '3', '2-prior-knowledge'"
        )


def _check_ip_version(value: str) -> None:
    _check_type("ip_version", value, str, "string")

    if value not in _IP_VERSIONS:
        raise ValueError("ip_version must be one of 'any', '4', '6'")


def _client_cert(value: Any) -> tuple[str, str, str]:
    """Return the certificate path, key path and key password."""

    if value is None:
        return "", "", ""

    parts = value if isinstance(value, tuple) else (value,)

    if not 1 <= len(parts) <= 3:
        raise ValueError(
            "client_cert must be a path, (cert, key) or (cert, key, password)"
        )

    paths = [fspath(path) for path in parts[:2]]

    for path in paths:
        _check_type("client_cert", path, str, "a string path")

        if not path or "\0" in path:
            raise ValueError("client_cert must have nonempty paths")

    password = parts[2] if len(parts) == 3 else ""
    _check_type("client_cert password", password, str, "string")

    if "\0" in password:
        raise ValueError("client_cert password must not contain null bytes")

    return paths[0], paths[1] if len(paths) == 2 else "", password


def _timeout_ms(
    timeout: float | tuple[float, float], *, allow_zero: bool = False
) -> tuple[int, int]:
    if isinstance(timeout, tuple):
        total, connect = timeout
    else:
        total, connect = timeout, 0.0
        allow_zero = False

    if total < 0 or (total == 0 and not allow_zero):
        raise ValueError("timeout must be greater than 0")

    if connect < 0:
        raise ValueError("connect_timeout must be 0 or greater")

    if total and connect > total:
        raise ValueError("connect_timeout must be less than or equal to timeout")

    total_ms = max(1, int(total * 1000)) if total else 0
    connect_ms = max(1, int(connect * 1000)) if connect else 0

    return total_ms, connect_ms


class Client:
    """RedC client for making HTTP requests"""

    def __init__(
        self,
        base_url: str | None = None,
        read_buffer_size: int = 262144,
        headers: dict[str, str | None] | None = None,
        persist_cookies: bool = False,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"] = "3",
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] = "default",
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] = "default",
        tls_groups: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] = "any",
        no_proxy: str | None = None,
        max_total_connections: int = 1024,
        max_host_connections: int = 64,
        max_idle_connections: int = 2048,
        max_concurrent_streams: int = 200,
        pool_min_size: int = 16,
        pool_max_size: int = 512,
        backend: Literal["threaded", "asyncio"] = "asyncio",
        timeout: float | tuple[float, float] = 30,
        cert: str | None = None,
        verbose: bool | None = None,
        raise_for_status: bool = False,
        json_encoder: Callable[..., str | bytes] = json_dumps,
        keep_alive: bool = True,
        *,
        ca_bundle: str | PathLike[str] | bytes | None = None,
        pinned_public_key: str | None = None,
        require_ocsp_staple: bool = False,
        doh_url: str | None = None,
        dns_servers: str | None = None,
        happy_eyeballs_delay_ms: int | None = None,
        netrc_file: str | PathLike[str] | None = None,
        allow_file_urls: bool = False,
        proxy_url: str | None = None,
        verify: bool = True,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        client_cert: (
            str
            | PathLike[str]
            | tuple[str | PathLike[str], str | PathLike[str]]
            | tuple[str | PathLike[str], str | PathLike[str], str]
            | None
        ) = None,
    ) -> None:
        """
        Initialize the RedC client

        Example:
            .. code-block:: python

                >>> client = Client(base_url="https://example.com")
                >>> response = await client.get("/api/data")

        Args:
            base_url (``str``, *optional*):
                The base URL for the client. Default is ``None``

            read_buffer_size (``int``, *optional*):
                The read buffer size for libcurl. Must be greater than ``1024`` bytes.
                Default is ``262144`` (256KB)

            headers (``dict``, *optional*):
                Headers to include in every request. Default is ``None``

            persist_cookies (``bool``, *optional*):
                Whether to persist cookies across requests. Default is ``False``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                Default is ``default``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                Default is ``default``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first (e.g. ``"X25519MLKEM768:X25519"``).
                ``None`` sends no list, so the TLS library uses its own defaults. Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                A hostname triggers a blocking DNS lookup. Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                The URL still supplies the request path and ``Host`` header. Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                Default is ``any``

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip ``proxy_url`` and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. ``None`` leaves that variable in effect.
                Default is ``None``

            max_total_connections (``int``, *optional*):
                The maximum number of active TCP connections allowed simultaneously.
                Set to ``0`` for unlimited. Default is ``1024``

            max_host_connections (``int``, *optional*):
                The maximum number of active connections allowed per specific host.
                Set to ``0`` for unlimited. Default is ``64``

            max_idle_connections (``int``, *optional*):
                The maximum size of the network connection cache (Keep-Alive).
                These are TCP connections kept open for reuse after a request completes.
                Default is ``2048``

            max_concurrent_streams (``int``, *optional*):
                The maximum number of concurrent streams allowed per HTTP/2 or HTTP/3 connection.
                Default is ``200``

            pool_min_size (``int``, *optional*):
                The number of internal request handles to pre-allocate during initialization to reduce startup latency.
                Default is ``16``

            pool_max_size (``int``, *optional*):
                The maximum number of reusable request handles to retain in the pool.
                Excess handles created during high concurrency are destroyed rather than recycled.
                Default is ``512``

            backend (``threaded`` | ``asyncio``, *optional*):
                Selects the execution backend used by RedC.

                ``asyncio`` is lightweight and performs best for low to moderate
                concurrency, where only a small number of requests are active.
                In such scenarios, it often provides lower latency and better
                performance

                ``threaded`` is optimized for higher concurrency and sustained load.
                While it may be less efficient for very small workloads, it generally
                achieves higher overall throughput (requests per second) as the number
                of concurrent requests increases

                As a rule of thumb:
                    - Low concurrency → ``asyncio``
                    - High concurrency → ``threaded``

                Default is ``asyncio``. Use ``threaded`` with the default Windows event loop.

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set
                a separate connection timeout. Default is ``30``.

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification.
                Default is ``None`` (uses the [trustifi](https://github.com/AYMENJD/trustifi) CA bundle)

            verbose (``bool``, *optional*):
                Force verbose output for all requests. Default is ``None``

            raise_for_status (``bool``, *optional*):
                If ``True``, automatically raises an :class:`redc.exceptions.HTTPError` for responses with HTTP status codes
                indicating an error (i.e., 4xx or 5xx) or base :class:`redc.exceptions.CurlError` for CURL errors (e.g., network issues, timeouts).
                Default is ``False``

            json_encoder (``Callable``, *optional*):
                A callable for encoding JSON data. Default is :class:`redc.utils.json_dumps`

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``True``, connections are reused for subsequent requests (default HTTP behavior).
                When ``False``, the connection is closed immediately after the transfer.
                Default is ``True``

            ca_bundle (``str`` | ``PathLike`` | ``bytes``, *optional*):
                CA certificates to trust, as the path of a PEM file or as PEM bytes. Cannot be combined
                with ``cert``. Default is ``None``

            pinned_public_key (``str``, *optional*):
                Public key the server must have, as ``sha256//`` hashes separated by ``;`` or the path of a
                public key file. Default is ``None``

            require_ocsp_staple (``bool``, *optional*):
                Whether to reject servers that do not staple a valid OCSP response. Default is ``False``

            doh_url (``str``, *optional*):
                HTTPS URL of a DNS-over-HTTPS server used to resolve hostnames. Default is ``None``

            dns_servers (``str``, *optional*):
                Comma-separated DNS server addresses. Needs libcurl built with c-ares. Default is ``None``

            happy_eyeballs_delay_ms (``int``, *optional*):
                Head start of IPv6 over IPv4 in milliseconds when a host has both.
                Default is ``None``, which uses the libcurl default of ``200``

            netrc_file (``str`` | ``PathLike``, *optional*):
                Path of a netrc file with credentials for requests without ``auth`` or an
                ``Authorization`` header. Default is ``None``

            allow_file_urls (``bool``, *optional*):
                Whether requests may read local files with ``file://`` URLs. Leave it off when
                URLs come from someone else. Default is ``False``

            proxy_url (``str``, *optional*):
                Proxy server URL for every request (e.g., ``http://user:pass@host:port``). Default is ``None``

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``True``

            auth (``tuple`` | ``str``, *optional*):
                Credentials for every request, whatever its host: ``(username, password)``,
                ``(username, password, type)`` or a Bearer token. Default is ``None``

            client_cert (``str`` | ``PathLike`` | ``tuple``, *optional*):
                Client certificate for mutual TLS: the path of a PEM file with the certificate and its key,
                ``(cert, key)`` or ``(cert, key, password)``. Default is ``None``

        Raises:
            ``TypeError``:
                If an option has the wrong type

            ``ValueError``:
                If an option has an invalid value
        """

        self.allowed_http_versions = _HTTP_VERSIONS

        _check_type("base_url", base_url, str, "string", optional=True)
        _check_type("read_buffer_size", read_buffer_size, int, "int")
        _check_type("persist_cookies", persist_cookies, bool, "bool")
        _check_http_version(http_version)
        _check_tls_version("tls_version", tls_version)
        _check_tls_version("tls_version_max", tls_version_max)
        _check_tls_range(tls_version, tls_version_max)
        _check_type("tls_groups", tls_groups, str, "string", optional=True)
        _check_type("interface", interface, str, "string", optional=True)
        _check_type("unix_socket", unix_socket, str, "string", optional=True)
        _check_ip_version(ip_version)
        _check_type("no_proxy", no_proxy, str, "string", optional=True)
        _check_type("cert", cert, str, "string", optional=True)
        _check_type("verbose", verbose, bool, "bool or None", optional=True)
        _check_type("raise_for_status", raise_for_status, bool, "bool")
        _check_type("keep_alive", keep_alive, bool, "bool")
        _check_type("allow_file_urls", allow_file_urls, bool, "bool")
        _check_type("proxy_url", proxy_url, str, "string", optional=True)
        _check_type("verify", verify, bool, "bool")
        _check_type("auth", auth, (str, tuple), "tuple or string", optional=True)

        for name, value, minimum in (
            ("read_buffer_size", read_buffer_size, 1024),
            ("max_total_connections", max_total_connections, 0),
            ("max_host_connections", max_host_connections, 0),
            ("max_idle_connections", max_idle_connections, 0),
            ("max_concurrent_streams", max_concurrent_streams, 0),
            ("pool_min_size", pool_min_size, 0),
            ("pool_max_size", pool_max_size, 1),
        ):
            if value < minimum:
                raise ValueError(f"{name} must be at least {minimum}")

        if pool_max_size < pool_min_size:
            raise ValueError("pool_max_size must be at least pool_min_size")

        if backend not in ("threaded", "asyncio"):
            raise ValueError("backend must be one of 'threaded' or 'asyncio'")

        self.verbose = verbose
        self.raise_for_status = raise_for_status
        self.__keep_alive = keep_alive

        self.__base_url = (
            parse_base_url(base_url) if isinstance(base_url, str) else None
        )

        self.__default_headers = Headers(
            {} if headers is None else _normalize_headers(headers, defaults=True)
        )

        self.__default_http_version = http_version
        self.__default_tls_version = tls_version
        self.__default_tls_version_max = tls_version_max
        self.__default_tls_groups = tls_groups
        self.__default_interface = interface or ""
        self.__default_unix_socket = unix_socket or ""
        self.__default_ip_version = ip_version
        self.__default_no_proxy = no_proxy
        self.__default_proxy_url = proxy_url or ""
        self.__default_verify = verify
        self.__default_auth = auth
        self.__timeout_ms = _timeout_ms(timeout, allow_zero=True)
        self.__timeout = timeout if isinstance(timeout, tuple) else (timeout, 0.0)

        if ca_bundle is None:
            self.__cert = cert if isinstance(cert, str) else trustifi.where()
        elif cert is not None:
            raise ValueError("cert and ca_bundle cannot both be set")
        elif isinstance(ca_bundle, bytes):
            if not ca_bundle:
                raise ValueError("ca_bundle PEM cannot be empty")

            self.__cert = ""
        else:
            self.__cert = fspath(ca_bundle)

            if not isinstance(self.__cert, str) or not self.__cert:
                raise ValueError("ca_bundle must be a nonempty path or PEM bytes")

        self.__ca_bundle_pem = ca_bundle if isinstance(ca_bundle, bytes) else None
        self.json_encoder = json_encoder
        self.__loop = asyncio.get_event_loop()
        self.__threaded = backend == "threaded"

        if not self.__threaded and isinstance(self.__loop, _PROACTOR_EVENT_LOOP):
            raise RuntimeError(
                'The Windows ProactorEventLoop does not support backend="asyncio". '
                'Use Client(backend="threaded").'
            )

        self.__websockets: set[WebSocket] | None = None
        self.__websocket_closing = False
        self.__websocket_pinned_key = pinned_public_key
        self.__websocket_require_ocsp = require_ocsp_staple
        self.__client_cert = _client_cert(client_cert)

        if "user-agent" not in self.__default_headers:
            self.__default_headers["user-agent"] = f"redc/{redc.__version__}"

        # Header lines of requests without their own headers, by the arguments of
        # __build_headers. None once default_headers was handed out.
        self.__default_header_lines: (
            dict[tuple[str | None, tuple[str, ...]], list[str]] | None
        ) = {}
        default_lines = self.__build_headers(None)

        self.__redc_ext = RedC(
            read_buffer_size=read_buffer_size,
            persist_cookies=persist_cookies,
            max_total_connections=max_total_connections,
            max_host_connections=max_host_connections,
            max_idle_connections=max_idle_connections,
            max_concurrent_streams=max_concurrent_streams,
            pool_min_size=pool_min_size,
            pool_max_size=pool_max_size,
            threaded=self.__threaded,
            default_headers=default_lines if len(default_lines) >= 32 else None,
        )

        if isinstance(ca_bundle, bytes):
            self.__redc_ext.set_ca_bundle(ca_bundle)

        if pinned_public_key is not None:
            if (
                not isinstance(pinned_public_key, str)
                or not pinned_public_key
                or "\0" in pinned_public_key
            ):
                raise ValueError(
                    "pinned_public_key must be a nonempty SPKI hash or file path"
                )

            self.__redc_ext.set_pinned_public_key(pinned_public_key)

        if client_cert is not None:
            self.__redc_ext.set_client_cert(*self.__client_cert)

        if require_ocsp_staple:
            self.__redc_ext.require_ocsp_staple()

        if doh_url is not None:
            parsed = urlsplit(doh_url)

            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.fragment
                or any(char <= " " for char in doh_url)
            ):
                raise ValueError(
                    "doh_url must be an HTTPS URL without credentials or a fragment"
                )

            self.__redc_ext.set_doh_url(doh_url)

        if dns_servers is not None:
            if (
                not isinstance(dns_servers, str)
                or not dns_servers.strip()
                or "\0" in dns_servers
            ):
                raise ValueError(
                    "dns_servers must be a comma-separated list of addresses"
                )

            self.__redc_ext.set_dns_servers(dns_servers)

        if happy_eyeballs_delay_ms is not None:
            if type(happy_eyeballs_delay_ms) is not int or happy_eyeballs_delay_ms < 0:
                raise ValueError(
                    "happy_eyeballs_delay_ms must be a nonnegative integer"
                )

            self.__redc_ext.set_happy_eyeballs_delay(happy_eyeballs_delay_ms)

        if netrc_file is not None:
            netrc_file = fspath(netrc_file)

            if not isinstance(netrc_file, str) or not netrc_file or "\0" in netrc_file:
                raise ValueError("netrc_file must be a nonempty path")

            self.__redc_ext.set_netrc(netrc_file)

        if allow_file_urls:
            self.__redc_ext.allow_file_urls()

        self.__websocket_network = (
            self.__default_interface,
            self.__default_unix_socket,
            ip_version,
            doh_url or "",
            dns_servers or "",
            -1 if happy_eyeballs_delay_ms is None else happy_eyeballs_delay_ms,
            netrc_file or "",
        )

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()

    @property
    def is_running(self) -> bool:
        """Checks if RedC is currently running

        Returns:
            ``bool``: ``True`` if RedC is running, False otherwise
        """

        return self.__redc_ext.is_running()

    @property
    def default_headers(self) -> Headers:
        """Returns the mutable default headers for subsequent requests."""

        # Once exposed, the mapping can change through any retained reference.
        self.__default_header_lines = None
        return self.__default_headers

    @property
    def curl_version(self) -> str:
        """Return current installed curl version info"""

        return self.__redc_ext.curl_version()

    @property
    def cookies(self) -> dict[str, str]:
        """Returns all stored session cookies as a dict

        Returns:
            ``dict[str, str]``
        """
        cookies = {}
        for cookie in self.__redc_ext.get_cookies(netscape=False):
            name = cookie["name"]
            value = cookie["value"]
            if name:
                cookies[name] = value
        return cookies

    @overload
    def get_cookies(
        self, netscape: Literal[False] = False
    ) -> list[dict[str, str | bool | int]]: ...

    @overload
    def get_cookies(self, netscape: Literal[True]) -> list[str]: ...

    def get_cookies(
        self, netscape: bool = False
    ) -> list[dict[str, str | bool | int]] | list[str]:
        """Retrieves currently stored session cookies

        Args:
            netscape (``bool``, *optional*):
                If ``True``, returns raw Netscape-formatted strings; if ``False``, returns dicts. Default is ``False``

        Returns:
            ``list[dict]`` | ``list[str]``
        """

        return self.__redc_ext.get_cookies(netscape)

    def clear_cookies(self) -> None:
        """Clears all cookies from the current session"""

        return self.__redc_ext.clear_cookies()

    @asynccontextmanager
    async def sse(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str | bytes, str | bytes | None] | None = None,
        read_timeout: float | None = None,
        max_event_bytes: int = 1 << 20,
        **kwargs: Any,
    ) -> AsyncIterator[AsyncIterator[ServerSentEvent]]:
        """Consume a server-sent event stream over HTTP.

        Example:
            .. code-block:: python

                >>> async with client.sse("/events", read_timeout=60) as events:
                ...     async for event in events:
                ...         print(event.data)

        Args:
            url (``str``):
                The URL of the stream, or a path if ``base_url`` is specified in ``Client``

            method (``str``, *optional*):
                The HTTP method to use. Default is ``GET``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. ``Accept`` is ``text/event-stream`` unless set here.
                Default is ``None``

            read_timeout (``float``, *optional*):
                Longest wait for body bytes in seconds. Comments the server sends as a heartbeat count too.
                Default is ``None``, which waits without a limit

            max_event_bytes (``int``, *optional*):
                Largest event to accept. Default is ``1048576`` (1 MiB)

            **kwargs:
                Any other argument of :meth:`redc.Client.request` or ``max_buffer_bytes``. ``timeout``
                sets a deadline for the whole stream, which has none by default

        Raises:
            ``HTTPError``:
                If the status code is between 400 and 599

            ``CurlError``:
                If the request fails before the response headers, or while reading events

            ``ValueError``:
                If the response is not an event stream, or an event exceeds ``max_event_bytes``

            ``asyncio.TimeoutError``:
                If ``read_timeout`` passes without any bytes
        """

        if read_timeout is not None and read_timeout <= 0:
            raise ValueError("read_timeout must be positive")

        if not isinstance(max_event_bytes, int) or max_event_bytes <= 0:
            raise ValueError("max_event_bytes must be a positive integer")

        request_headers: dict[str | bytes, str | bytes | None] = {
            "Accept": "text/event-stream"
        }

        if headers is not None:
            request_headers.update(headers)

        kwargs.setdefault("timeout", (None, self.__timeout[1] or self.__timeout[0]))

        async with self.stream(
            method, url, headers=request_headers, **kwargs
        ) as response:
            response.raise_for_status()
            content_type = response.headers.get("content-type", "")

            if (
                response.status_code != 204
                and content_type.split(";", 1)[0].strip().lower() != "text/event-stream"
            ):
                raise ValueError("Expected a text/event-stream response")

            events = _parse_events(response.iter_bytes(), max_event_bytes, read_timeout)

            try:
                yield events
            finally:
                await events.aclose()

    @asynccontextmanager
    async def stream(
        self,
        method: str,
        url: str,
        *,
        timeout: float | tuple[float | None, float] | None = None,
        max_buffer_bytes: int = 262144,
        **kwargs: Any,
    ) -> AsyncIterator[StreamResponse]:
        """Open an HTTP response and consume its body with an async iterator.

        Example:
            .. code-block:: python

                >>> async with client.stream("GET", "/big-file") as response:
                ...     async for chunk in response.iter_bytes():
                ...         print(len(chunk))

        Args:
            method (``str``):
                The HTTP method to use (e.g., "GET", "POST")

            url (``str``):
                The URL to send the request to or path if ``base_url`` is specified in ``Client``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds, including the body. Use ``(total, connect)`` to set a
                separate connection timeout and ``(None, connect)`` for a stream without a total deadline.
                ``None`` uses the client default.

            max_buffer_bytes (``int``, *optional*):
                Amount of unread data that pauses the transfer. Default is ``262144`` (256 KiB)

            **kwargs:
                Any other argument of :meth:`redc.Client.request`

        Raises:
            ``CurlError``:
                If the request fails before the response headers, or while reading the body

            ``HTTPError``:
                If the client has ``raise_for_status=True`` and the status code is between 400 and 599
        """

        if not isinstance(max_buffer_bytes, int) or max_buffer_bytes <= 0:
            raise ValueError("max_buffer_bytes must be a positive integer")

        if isinstance(timeout, tuple):
            total, connect = timeout
            timeout = (0 if total is None else total, connect)

        transfer = _StreamTransfer(max_buffer_bytes, self.__redc_ext.resume_stream)
        transfer.task = asyncio.create_task(
            self.request(
                method, url, timeout=timeout, stream_callback=transfer, **kwargs
            )
        )
        transfer.task.add_done_callback(lambda _: transfer.changed.set())

        try:
            response = await transfer.wait_for_headers()

            if self.raise_for_status:
                response.raise_for_status()

            yield response
        finally:
            await transfer.close()

    async def request(
        self,
        method: str,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        json: Any = None,
        data: (
            dict[str, str | list[str]]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | bytearray
            | memoryview
            | BinaryIO
            | AsyncBody
            | None
        ) = None,
        files: (
            dict[
                str,
                (
                    (str | bytes | BinaryIO)
                    | tuple[str, (str | bytes | BinaryIO)]
                    | tuple[str, (str | bytes | BinaryIO), str]
                    | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                ),
            ]
            | list[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ]
            ]
            | tuple[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ],
                ...,
            ]
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        verify: bool | None = None,
        cert: str | None = None,
        stream_callback: StreamCallback | _StreamTransfer | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Response:
        """
        Make an HTTP request with the specified method and parameters

        Example:
            .. code-block:: python

                >>> response = await client.request("GET", "/api/data", headers={"Authorization": "Bearer token"})

        Args:
            method (``str``):
                The HTTP method to use (e.g., "GET", "POST")

            url (``str``):
                The URL to send the request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            json (``Any``, *optional*):
                Value to send as a JSON body. Cannot be combined with ``data`` or ``files``.
                Default is ``None``

            data (``dict`` | ``list[tuple]`` | ``bytes`` | ``str`` | ``BinaryIO`` | :class:`redc.AsyncBody`, *optional*):
                Data to send in the body of the Request.
                - If a **dict** or **list of tuples**: Sends as ``application/x-www-form-urlencoded``.
                  A list as a **dict** value repeats the field.
                - If **bytes**, **bytearray**, **memoryview** or **str**: Sends as raw body.
                - If a binary **file-like object** (has ``readinto``): Streams the data.
                - If an **AsyncBody**: Streams what an async iterator yields.
                - If ``files`` is provided, ``data`` constitutes the non-file fields of the multipart request.
                Default is ``None``

            files (``dict`` | ``list[tuple]``, *optional*):
                Dictionary of ``name: file-val``, or a list of such pairs to repeat a name, for multipart encoding upload.
                ``file-val`` can be
                - A **string** (file path).
                - **bytes** (file content).
                - A **file-like object** (stream).
                - A **tuple** in the format
                    - ``('filename', file-val)``
                    - ``('filename', file-val, 'content_type')``
                    - ``('filename', file-val, 'content_type', custom_headers)``
                        where ``custom_headers`` is a ``dict`` containing additional headers for the file part.
                Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`

        Raises:
            ``TypeError``:
                If an argument has the wrong type

            ``ValueError``:
                If an argument has an invalid value, such as a header with a line break

            ``HTTPError``:
                If the client has ``raise_for_status=True`` and the status code is between 400 and 599

            ``CurlError``:
                If the client has ``raise_for_status=True`` and the request fails. Otherwise the response
                has a ``status_code`` of ``-1``
        """

        if method not in _METHODS:
            method = _check_method(method)

        if data is not None and isinstance(data, AsyncBody):
            if files is not None or json is not None or method == "HEAD":
                raise ValueError("AsyncBody requires a direct request body")

            if data.length == 0:
                empty = _UploadTransfer(data)
                await empty.produce(lambda: None)

                if empty.error is not None:
                    raise empty.error

                data = b""
            else:
                upload = (
                    _UploadTransfer(data)
                    if data.length is None
                    else _SizedUploadTransfer(data)
                )
                producer = asyncio.create_task(
                    upload.produce(lambda: self.__redc_ext.resume_stream(upload.future))
                )

                try:
                    return await self.request(
                        method,
                        url,
                        params=params,
                        data=upload,
                        headers=headers,
                        cookies=cookies,
                        http_version=http_version,
                        tls_version=tls_version,
                        tls_version_max=tls_version_max,
                        tls_groups=tls_groups,
                        timeout=timeout,
                        allow_redirects=allow_redirects,
                        proxy_url=proxy_url,
                        no_proxy=no_proxy,
                        interface=interface,
                        unix_socket=unix_socket,
                        ip_version=ip_version,
                        auth=auth,
                        verify=verify,
                        cert=cert,
                        stream_callback=stream_callback,
                        progress_callback=progress_callback,
                        verbose=verbose,
                        keep_alive=keep_alive,
                    )
                finally:
                    await upload.stop(producer)

        if stream_callback is not None:
            if isinstance(stream_callback, StreamCallback):
                stream_callback = stream_callback.callback
            elif not isinstance(stream_callback, _StreamTransfer):
                raise TypeError("stream_callback must be of type StreamCallback")

        if progress_callback is not None:
            if not isinstance(progress_callback, ProgressCallback):
                raise TypeError("progress_callback must be of type ProgressCallback")

            progress_callback = progress_callback.callback

        if http_version is not None:
            _check_http_version(http_version)

        check_tls_range = tls_version is not None or tls_version_max is not None

        if tls_version is None:
            tls_version = self.__default_tls_version
        else:
            _check_tls_version("tls_version", tls_version)

        if tls_version_max is None:
            tls_version_max = self.__default_tls_version_max
        else:
            _check_tls_version("tls_version_max", tls_version_max)

        if tls_groups is None:
            tls_groups = self.__default_tls_groups
        else:
            _check_type("tls_groups", tls_groups, str, "string")

        if check_tls_range:
            _check_tls_range(tls_version, tls_version_max)

        if interface is None:
            interface = self.__default_interface
        else:
            _check_type("interface", interface, str, "string")

        if unix_socket is None:
            unix_socket = self.__default_unix_socket
        else:
            _check_type("unix_socket", unix_socket, str, "string")

        if ip_version is None:
            ip_version = self.__default_ip_version
        else:
            _check_ip_version(ip_version)

        if no_proxy is None:
            no_proxy = self.__default_no_proxy
        else:
            _check_type("no_proxy", no_proxy, str, "string")

        if proxy_url is None:
            proxy_url = self.__default_proxy_url

        if verify is None:
            verify = self.__default_verify

        if auth is None:
            auth = self.__default_auth

        # Headers libcurl would add on its own, unless the caller sets them.
        remove: tuple[str, ...] = ()

        if json is not None:
            if data is not None or files is not None:
                raise ValueError("json cannot be combined with data or files")

            json = self.json_encoder(json)

            if isinstance(json, str):
                json = json.encode("utf-8")

            headers = self.__build_headers(
                headers,
                content_type="application/json",
                remove=_NO_EXPECT if len(json) > _MAX_PLAIN_BODY else (),
            )
        else:
            if data is not None:
                if not isinstance(data, (bytes, str)):
                    data = _check_body(data)
                    remove = _NO_EXPECT

                    if method == "POST" and hasattr(data, "readinto"):
                        remove = _NO_EXPECT_OR_TYPE
                elif len(data) > _MAX_PLAIN_BODY:
                    remove = _NO_EXPECT
            elif files is not None:
                remove = _NO_EXPECT
            elif method in _BODY_METHODS:
                # Send "Content-Length: 0", which some servers require.
                data = b""
                remove = _NO_TYPE

            headers = self.__build_headers(headers, remove=remove)

        if timeout is None:
            timeout_ms, connect_timeout_ms = self.__timeout_ms

            if timeout_ms == 0 and not isinstance(stream_callback, _StreamTransfer):
                raise ValueError("timeout must be greater than 0")
        else:
            timeout_ms, connect_timeout_ms = _timeout_ms(
                timeout, allow_zero=isinstance(stream_callback, _StreamTransfer)
            )

        if self.__base_url and not url[:8].lower().startswith(("http://", "https://")):
            url = f"{self.__base_url}{url.lstrip('/')}"

        # Positional, because matching 30 names on every request is measurable. Keep
        # the order of RedC::request.
        future = self.__redc_ext.request(
            method,
            url,
            params,
            json,
            data,
            files,
            headers,
            cookies,
            http_version or self.__default_http_version,
            tls_version,
            tls_version_max,
            timeout_ms,
            connect_timeout_ms,
            allow_redirects,
            proxy_url,
            "" if no_proxy is None else no_proxy,
            no_proxy is not None,
            interface,
            unix_socket,
            ip_version,
            auth,
            verify,
            cert or self.__cert,
            stream_callback,
            progress_callback,
            self.verbose or verbose,
            self.__keep_alive if keep_alive is None else keep_alive,
            tls_groups or "",
            data is not None
            and (type(data) is _UploadTransfer or type(data) is _SizedUploadTransfer),
        )
        try:
            result = await future
        except asyncio.CancelledError:
            self.__redc_ext.cancel(future)
            raise

        return Response(*result, raise_for_status=self.raise_for_status)

    # The methods below return the coroutine of request() itself, which saves a
    # second one for every request.
    @markcoroutinefunction
    def get(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        stream_callback: StreamCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a GET request

        Example:
            .. code-block:: python

                >>> response = await client.get("/api/data", headers={"Authorization": "Bearer token"})

        Args:
            url (``str``):
                The URL to send the GET request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="GET",
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            stream_callback=stream_callback,
            progress_callback=progress_callback,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def head(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a HEAD request

        Example:
            .. code-block:: python

                >>> response = await client.head("/api/data", headers={"Authorization": "Bearer token"})

        Args:
            url (``str``):
                The URL to send the HEAD request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="HEAD",
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def post(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        json: Any = None,
        data: (
            dict[str, str | list[str]]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | bytearray
            | memoryview
            | BinaryIO
            | AsyncBody
            | None
        ) = None,
        files: (
            dict[
                str,
                (
                    (str | bytes | BinaryIO)
                    | tuple[str, (str | bytes | BinaryIO)]
                    | tuple[str, (str | bytes | BinaryIO), str]
                    | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                ),
            ]
            | list[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ]
            ]
            | tuple[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ],
                ...,
            ]
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        stream_callback: StreamCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a POST request

        Example:
            .. code-block:: python

                >>> response = await client.post(
                ...     "/api/data",
                ...     json={"key": "value"},
                ...     headers={"Authorization": "Bearer token"}
                ... )

        Args:
            url (``str``):
                The URL to send the POST request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            json (``Any``, *optional*):
                JSON data to send in the request body. Default is ``None``

            data (``dict`` | ``list[tuple]`` | ``bytes`` | ``str`` | ``BinaryIO`` | :class:`redc.AsyncBody`, *optional*):
                Data to send in the body of the Request.
                - If a **dict** or **list of tuples**: Sends as ``application/x-www-form-urlencoded``.
                  A list as a **dict** value repeats the field.
                - If **bytes**, **bytearray**, **memoryview** or **str**: Sends as raw body.
                - If a binary **file-like object** (has ``readinto``): Streams the data.
                - If an **AsyncBody**: Streams what an async iterator yields.
                - If ``files`` is provided, ``data`` constitutes the non-file fields of the multipart request.
                Default is ``None``

            files (``dict`` | ``list[tuple]``, *optional*):
                Dictionary of ``name: file-val``, or a list of such pairs to repeat a name, for multipart encoding upload.
                ``file-val`` can be
                - A **string** (file path).
                - **bytes** (file content).
                - A **file-like object** (stream).
                - A **tuple** in the format
                    - ``('filename', file-val)``
                    - ``('filename', file-val, 'content_type')``
                    - ``('filename', file-val, 'content_type', custom_headers)``
                        where ``custom_headers`` is a ``dict`` containing additional headers for the file part.
                Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="POST",
            url=url,
            params=params,
            json=json,
            data=data,
            files=files,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            stream_callback=stream_callback,
            progress_callback=progress_callback,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def put(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        json: Any = None,
        data: (
            dict[str, str | list[str]]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | bytearray
            | memoryview
            | BinaryIO
            | AsyncBody
            | None
        ) = None,
        files: (
            dict[
                str,
                (
                    (str | bytes | BinaryIO)
                    | tuple[str, (str | bytes | BinaryIO)]
                    | tuple[str, (str | bytes | BinaryIO), str]
                    | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                ),
            ]
            | list[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ]
            ]
            | tuple[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ],
                ...,
            ]
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        stream_callback: StreamCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a PUT request

        Example:
            .. code-block:: python

                >>> response = await client.put(
                ...     "/api/data/1",
                ...     json={"key": "new_value"},
                ...     headers={"Authorization": "Bearer token"}
                ... )

        Args:
            url (``str``):
                The URL to send the PUT request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            json (``Any``, *optional*):
                JSON data to send in the request body. Default is ``None``

            data (``dict`` | ``list[tuple]`` | ``bytes`` | ``str`` | ``BinaryIO`` | :class:`redc.AsyncBody`, *optional*):
                Data to send in the body of the Request.
                - If a **dict** or **list of tuples**: Sends as ``application/x-www-form-urlencoded``.
                  A list as a **dict** value repeats the field.
                - If **bytes**, **bytearray**, **memoryview** or **str**: Sends as raw body.
                - If a binary **file-like object** (has ``readinto``): Streams the data.
                - If an **AsyncBody**: Streams what an async iterator yields.
                - If ``files`` is provided, ``data`` constitutes the non-file fields of the multipart request.
                Default is ``None``

            files (``dict`` | ``list[tuple]``, *optional*):
                Dictionary of ``name: file-val``, or a list of such pairs to repeat a name, for multipart encoding upload.
                ``file-val`` can be
                - A **string** (file path).
                - **bytes** (file content).
                - A **file-like object** (stream).
                - A **tuple** in the format
                    - ``('filename', file-val)``
                    - ``('filename', file-val, 'content_type')``
                    - ``('filename', file-val, 'content_type', custom_headers)``
                        where ``custom_headers`` is a ``dict`` containing additional headers for the file part.
                Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="PUT",
            url=url,
            params=params,
            json=json,
            data=data,
            files=files,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            stream_callback=stream_callback,
            progress_callback=progress_callback,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def patch(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        json: Any = None,
        data: (
            dict[str, str | list[str]]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | bytearray
            | memoryview
            | BinaryIO
            | AsyncBody
            | None
        ) = None,
        files: (
            dict[
                str,
                (
                    (str | bytes | BinaryIO)
                    | tuple[str, (str | bytes | BinaryIO)]
                    | tuple[str, (str | bytes | BinaryIO), str]
                    | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                ),
            ]
            | list[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ]
            ]
            | tuple[
                tuple[
                    str,
                    (
                        (str | bytes | BinaryIO)
                        | tuple[str, (str | bytes | BinaryIO)]
                        | tuple[str, (str | bytes | BinaryIO), str]
                        | tuple[str, (str | bytes | BinaryIO), str, dict[str, str]]
                    ),
                ],
                ...,
            ]
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        stream_callback: StreamCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a PATCH request

        Example:
            .. code-block:: python

                >>> response = await client.patch(
                ...     "/api/data/1",
                ...     json={"key": "updated_value"},
                ...     headers={"Authorization": "Bearer token"}
                ... )

        Args:
            url (``str``):
                The URL to send the PATCH request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            json (``Any``, *optional*):
                JSON data to send in the request body. Default is ``None``

            data (``dict`` | ``list[tuple]`` | ``bytes`` | ``str`` | ``BinaryIO`` | :class:`redc.AsyncBody`, *optional*):
                Data to send in the body of the Request.
                - If a **dict** or **list of tuples**: Sends as ``application/x-www-form-urlencoded``.
                  A list as a **dict** value repeats the field.
                - If **bytes**, **bytearray**, **memoryview** or **str**: Sends as raw body.
                - If a binary **file-like object** (has ``readinto``): Streams the data.
                - If an **AsyncBody**: Streams what an async iterator yields.
                - If ``files`` is provided, ``data`` constitutes the non-file fields of the multipart request.
                Default is ``None``

            files (``dict`` | ``list[tuple]``, *optional*):
                Dictionary of ``name: file-val``, or a list of such pairs to repeat a name, for multipart encoding upload.
                ``file-val`` can be
                - A **string** (file path).
                - **bytes** (file content).
                - A **file-like object** (stream).
                - A **tuple** in the format
                    - ``('filename', file-val)``
                    - ``('filename', file-val, 'content_type')``
                    - ``('filename', file-val, 'content_type', custom_headers)``
                        where ``custom_headers`` is a ``dict`` containing additional headers for the file part.
                Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="PATCH",
            url=url,
            params=params,
            json=json,
            data=data,
            files=files,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            stream_callback=stream_callback,
            progress_callback=progress_callback,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def delete(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        stream_callback: StreamCallback | None = None,
        progress_callback: ProgressCallback | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make a DELETE request

        Example:
            .. code-block:: python

                >>> response = await client.delete("/api/data/1", headers={"Authorization": "Bearer token"})

        Args:
            url (``str``):
                The URL to send the DELETE request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            stream_callback (:class:`redc.StreamCallback`, *optional*):
                Callback for streaming response data. Default is ``None``

            progress_callback (:class:`redc.ProgressCallback`, *optional*):
                Callback for tracking upload and download progress. Default is ``None``

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="DELETE",
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            stream_callback=stream_callback,
            progress_callback=progress_callback,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @markcoroutinefunction
    def options(
        self,
        url: str,
        params: (
            dict[str, str | list[str] | None]
            | list[tuple[str, str]]
            | tuple[tuple[str, str], ...]
            | str
            | bytes
            | None
        ) = None,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        cookies: dict[str, str] | None = None,
        http_version: Literal["auto", "1", "1.1", "2", "3", "2-prior-knowledge"]
        | None = None,
        tls_version: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_version_max: Literal["default", "1.0", "1.1", "1.2", "1.3"] | None = None,
        tls_groups: str | None = None,
        timeout: float | tuple[float, float] | None = None,
        allow_redirects: bool | int = True,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        interface: str | None = None,
        unix_socket: str | None = None,
        ip_version: Literal["any", "4", "6"] | None = None,
        verify: bool | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        cert: str | None = None,
        verbose: bool = False,
        keep_alive: bool | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """
        Make an OPTIONS request

        Example:
            .. code-block:: python

                >>> response = await client.options("/api/data", headers={"Authorization": "Bearer token"})

        Args:
            url (``str``):
                The URL to send the OPTIONS request to or path if ``base_url`` is specified in ``Client``

            params (``dict`` | ``list[tuple]`` | ``str`` | ``bytes``, *optional*):
                Query parameters to add to the URL. A list as a **dict** value repeats the name.
                Names and values are percent-encoded, while ``str`` and ``bytes`` are used as a finished
                query string. Default is ``None``

            headers (``dict[str, str]``, *optional*):
                Headers to include in the request. Default is ``None``

            cookies (``dict[str, str]``, *optional*):
                Cookies to include in the request. Default is ``None``

            http_version (``auto`` | ``1`` | ``1.1`` | ``2`` | ``3``, *optional*):
                Preferred HTTP version to attempt; libcurl may downgrade version as needed. Default is ``3``

            tls_version (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Minimum TLS version (this version or later). ``default`` leaves the floor to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_version_max (``default`` | ``1.0`` | ``1.1`` | ``1.2`` | ``1.3``, *optional*):
                Maximum TLS version. ``default`` leaves the cap to libcurl.
                When ``None``, uses the client-level default. Default is ``None``

            tls_groups (``str``, *optional*):
                Key exchange groups for TLS, colon-separated, most preferred first.
                When ``None``, uses the client-level default. Default is ``None``

            timeout (``float`` | ``tuple``, *optional*):
                Total transfer deadline in seconds. Use ``(total, connect)`` to set a
                separate connection timeout. ``None`` uses the client default.

            allow_redirects (``bool`` | ``int``, *optional*):
                Whether to follow HTTP redirects. ``True`` enables redirects with a default limit of ``30``.
                ``int`` sets a custom limit, ``False`` disables redirects. Default is ``True``

            proxy_url (``str``, *optional*):
                The proxy server URL to use for the request (e.g., ``http://user:pass@host:port``).
                ``""`` skips the proxy of the client. Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy and connect directly.
                ``*`` skips the proxy for every host. ``""`` proxies every host and ignores
                the ``no_proxy`` environment variable. When ``None``, uses the client-level default.
                Default is ``None``

            interface (``str``, *optional*):
                Local interface name or IP address for outgoing connections.
                ``if!``, ``host!``, and ``ifhost!`` prefixes are passed through to libcurl.
                When ``None``, uses the client-level default. ``""`` does not bind for this request.
                Default is ``None``

            unix_socket (``str``, *optional*):
                Path of a Unix domain socket to connect to instead of the host in the URL.
                When ``None``, uses the client-level default. ``""`` uses a normal TCP connection.
                Default is ``None``

            ip_version (``any`` | ``4`` | ``6``, *optional*):
                Which addresses of a hostname may be used. A numeric address in the URL is used as written.
                When ``None``, uses the client-level default. Default is ``None``

            auth (``tuple`` | ``str``, *optional*):
                A tuple of ``(username, password)`` or ``(username, password, type)`` for HTTP authentication or a string for Bearer authentication.
                Supported types are: ``basic``, ``digest``, ``digest_ie``, ``ntlm`` and ``any``. The default type is ``basic``.
                ``""`` sends no credentials. Default is ``None``, which uses the client value

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification. Default is ``None``, which uses the trustifi CA bundle

            verbose (``bool``, *optional*):
                Whether to enable verbose output for the request. Default is ``False``

            keep_alive (``bool``, *optional*):
                Whether to keep the underlying TCP connection alive after the request completes.
                When ``None``, uses the client-level default. Default is ``None``

        Returns:
            :class:`redc.Response`
        """

        return self.request(
            method="OPTIONS",
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            http_version=http_version or self.__default_http_version,
            tls_version=tls_version,
            tls_version_max=tls_version_max,
            tls_groups=tls_groups,
            timeout=timeout,
            allow_redirects=allow_redirects,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            interface=interface,
            unix_socket=unix_socket,
            ip_version=ip_version,
            auth=auth,
            verify=verify,
            cert=cert,
            verbose=verbose,
            keep_alive=keep_alive,
        )

    @asynccontextmanager
    async def websocket(
        self,
        url: str,
        *,
        headers: dict[str | bytes, str | bytes | None] | None = None,
        verify: bool | None = None,
        cert: str | None = None,
        proxy_url: str | None = None,
        no_proxy: str | None = None,
        auth: (
            tuple[str, str]
            | tuple[str, str, Literal["basic", "digest", "digest_ie", "ntlm", "any"]]
            | str
            | None
        ) = None,
        timeout: float | tuple[float, float] | None = None,
        max_message_bytes: int = 16 * 1024 * 1024,
    ) -> AsyncIterator[WebSocket]:
        """Connect to an absolute ws:// or wss:// URL.

        Example:
            .. code-block:: python

                >>> async with client.websocket("wss://example.com/ws") as socket:
                ...     await socket.send("hello")
                ...     print(await socket.recv())

        Args:
            url (``str``):
                Absolute ``ws://`` or ``wss://`` URL. ``base_url`` does not apply

            headers (``dict[str, str]``, *optional*):
                Headers to include in the handshake. Default is ``None``

            verify (``bool``, *optional*):
                Whether to verify SSL certificates. Default is ``None``, which uses the client value

            cert (``str``, *optional*):
                Path to a CA certificate bundle file for SSL/TLS verification.
                Default is ``None``, which uses the client value

            proxy_url (``str``, *optional*):
                The proxy server URL to use. ``""`` skips the proxy of the client.
                Default is ``None``, which uses the client value

            no_proxy (``str``, *optional*):
                Comma-separated hosts that skip the proxy. Default is ``None``, which uses the client value

            auth (``tuple`` | ``str``, *optional*):
                Credentials for the handshake, as in :meth:`redc.Client.request`.
                Default is ``None``, which uses the client value

            timeout (``float`` | ``tuple``, *optional*):
                Handshake deadline in seconds. Use ``(total, connect)`` to set a separate connection timeout.
                ``None`` uses the client default.

            max_message_bytes (``int``, *optional*):
                Largest message to send or receive. Default is ``16777216`` (16 MiB)

        Raises:
            ``ValueError``:
                If the URL is not an absolute ``ws://`` or ``wss://`` URL

            ``RuntimeError``:
                If the client is closed or the server refuses the upgrade
        """

        if self.__websocket_closing or not self.is_running:
            raise RuntimeError("Client is closed")

        parsed = urlsplit(url)

        if parsed.scheme not in ("ws", "wss") or not parsed.hostname:
            raise ValueError("websocket requires an absolute ws:// or wss:// URL")

        if timeout is None:
            timeout = self.__timeout
        elif not isinstance(timeout, tuple):
            timeout = (timeout, 0.0)

        ws = WebSocket(
            url,
            self.__build_headers(headers),
            cert or self.__cert,
            self.__default_verify if verify is None else verify,
            self.__default_proxy_url if proxy_url is None else proxy_url,
            self.__default_no_proxy if no_proxy is None else no_proxy,
            timeout,
            max_message_bytes,
            ca_bundle=None if cert else self.__ca_bundle_pem,
            pinned_public_key=self.__websocket_pinned_key,
            require_ocsp_staple=self.__websocket_require_ocsp,
            tls_version=self.__default_tls_version,
            tls_version_max=self.__default_tls_version_max,
            tls_groups=self.__default_tls_groups or "",
            auth=self.__default_auth if auth is None else auth,
            client_cert=self.__client_cert,
            network=self.__websocket_network,
        )

        if self.__websockets is None:
            self.__websockets = set()

        self.__websockets.add(ws)

        try:
            await ws._connect()
            yield ws
        finally:
            try:
                await ws.aclose()
            finally:
                self.__websockets.discard(ws)

    async def close(self) -> None:
        """
        Close the RedC client and free up resources.

        This method must be called when the client is no longer needed to avoid memory leaks
        or unexpected behavior
        """

        self.__websocket_closing = True

        if self.__websockets:
            await asyncio.gather(*(ws.aclose() for ws in self.__websockets))

        if self.__threaded:
            await self.__loop.run_in_executor(None, self.__redc_ext.close)
        else:
            self.__redc_ext.close()

    def __build_headers(
        self,
        headers: dict[str | bytes, str | bytes | None] | None,
        content_type: str | None = None,
        remove: tuple[str, ...] = (),
    ) -> list[str]:
        cache = self.__default_header_lines

        if headers is None and cache is not None:
            lines = cache.get((content_type, remove))

            if lines is not None:
                return lines

        if cache is None:
            # The mapping is public now, so check it again on every request.
            merged = _normalize_headers(self.__default_headers, defaults=True)
        else:
            merged = dict(self.__default_headers)

        if headers is not None:
            merged.update(_normalize_headers(headers))

        if content_type is not None:
            merged.setdefault("content-type", content_type)

        lines = [f"{name}:" for name in remove if name not in merged]

        for name, value in merged.items():
            for item in value if isinstance(value, list) else (value,):
                lines.append(
                    f"{name};" if item is None or item == "" else f"{name}: {item}"
                )

        if headers is None and cache is not None:
            cache[content_type, remove] = lines

        return lines
