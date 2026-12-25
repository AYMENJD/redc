from __future__ import annotations

import codecs
from email.message import Message
from functools import cached_property, lru_cache
from typing import Any

from .codes import HTTPStatus
from .exceptions import HTTPError, exception_from_code
from .redc_ext import _charset_fast, _TransferDetails
from .utils import Headers, History, json_loads, parse_link_header


@lru_cache(maxsize=128)
def _declared_charset(content_type: str) -> str | None:
    charset = _charset_fast(content_type)

    if charset is not NotImplemented:
        return charset

    message = Message()
    message["Content-Type"] = content_type

    return message.get_content_charset()


# Encodings that only Python has. No server sends them in good faith, and decoding
# punycode takes quadratic time, which would let a response block the event loop.
_PYTHON_ENCODINGS = frozenset(
    (
        "idna",
        "mbcs",
        "oem",
        "palmos",
        "punycode",
        "raw-unicode-escape",
        "undefined",
        "unicode-escape",
    )
)


@lru_cache(maxsize=128)
def _response_encoding(charset: str) -> str:
    """Return the encoding of a declared charset, or raise LookupError."""

    encoding = codecs.lookup(charset).name

    if encoding.replace("_", "-") in _PYTHON_ENCODINGS:
        raise LookupError(f"unknown encoding: {charset}")

    return encoding


class Response:
    primary_ip: str
    """IP address of the host this request connected to"""

    primary_port: int
    """Port of the host this request connected to"""

    local_ip: str
    """Local IP address used for this connection"""

    local_port: int
    """Local port used for this connection"""

    new_connections: int
    """Number of successful new connections made during the transfer"""

    connection_id: int
    """Final connection ID within the client, or -1 when unavailable"""

    queue_time_us: int
    """Time spent queued for a connection, in microseconds"""

    dns_time_us: int
    """DNS lookup time in microseconds"""

    connect_time_us: int
    """TCP connect time in microseconds"""

    tls_time_us: int
    """TLS handshake time in microseconds"""

    first_byte_time_us: int
    """Time until the first response byte, in microseconds, from the start of the transfer"""

    redirect_time_us: int
    """Time spent following redirects before the final transfer, in microseconds"""

    download_size: int
    """Total number of bytes downloaded"""

    download_speed: int
    """Average download speed in bytes per second"""

    upload_size: int
    """Total number of bytes uploaded"""

    upload_speed: int
    """Average upload speed in bytes per second"""

    elapsed_us: int
    """Elapsed time in microseconds"""

    __details = None
    __history = None
    __trailers = None

    def __init__(
        self,
        status_code: int,
        headers: bytes,
        response: bytes,
        url: str,
        http_version: str,
        redirect_count: int,
        curl_code: int,
        curl_error_message: str,
        verbose_output: bytes,
        parsed_headers: Headers | None = None,
        status_http_version: str = "",
        status_code_from_headers: int = 0,
        trailer_bytes: bytes = b"",
        details: _TransferDetails | None = None,
        raise_for_status: bool = False,
    ):
        """Represents an HTTP response of RedC"""

        self.status_code: int = status_code
        """HTTP response status code; If the value is ``-1``, it indicates a cURL error occurred"""

        self.headers: Headers | None = parsed_headers
        """HTTP response headers"""

        self.url: str = url
        """Final effective URL used for the request"""

        self.http_version: str = http_version
        """Used HTTP version"""

        self.redirect_count: int = redirect_count
        """Number of redirects followed"""

        self.curl_code: int = curl_code
        """CURL return code"""

        self.curl_error_message: str = curl_error_message
        """CURL error message"""

        self.__response = response
        self.__raw_headers = headers
        self.__trailer_bytes = trailer_bytes
        self.__hist_http_version = status_http_version
        self.__hist_status_code = status_code_from_headers
        self.__verbose = verbose_output
        self.__details = details

        if raise_for_status:
            self.raise_for_status()

    def __getattr__(self, name: str) -> Any:
        # Only runs for a missing attribute: the first use of a transfer detail stores all of them.
        details = self.__details.attributes() if self.__details else {}

        if name not in details:
            raise AttributeError(
                f"{type(self).__name__!r} object has no attribute {name!r}"
            )

        for key, value in details.items():
            self.__dict__.setdefault(key, value)

        return self.__dict__[name]

    def __getstate__(self) -> dict[str, Any]:
        # The native details cannot be pickled, so store their values.
        details = self.__details.attributes() if self.__details else {}

        return {**details, **self.__dict__, "_Response__details": None}

    def __dir__(self) -> list[str]:
        return [*super().__dir__(), *Response.__annotations__]

    @property
    def queue_time(self) -> float:
        """Time spent queued for a connection, in seconds"""

        return self.queue_time_us / 1_000_000

    @property
    def dns_time(self) -> float:
        """DNS lookup time in seconds"""

        return self.dns_time_us / 1_000_000

    @property
    def connect_time(self) -> float:
        """TCP connect time in seconds"""

        return self.connect_time_us / 1_000_000

    @property
    def tls_time(self) -> float:
        """TLS handshake time in seconds"""

        return self.tls_time_us / 1_000_000

    @property
    def first_byte_time(self) -> float:
        """Time until the first response byte, in seconds, from the start of the transfer"""

        return self.first_byte_time_us / 1_000_000

    @property
    def redirect_time(self) -> float:
        """Time spent following redirects before the final transfer, in seconds"""

        return self.redirect_time_us / 1_000_000

    @property
    def elapsed(self) -> float:
        """Elapsed time in seconds"""

        return self.elapsed_us / 1_000_000

    @property
    def content(self) -> bytes:
        """Returns the raw response content"""
        return self.__response

    @cached_property
    def links(self) -> list[dict[str, str]] | None:
        """Returns the parsed Link HTTP header

        Returns a list of dictionaries, where each dictionary contains the link
        target (``url``) and other parameters (e.g., ``rel``, ``title``)

        Returns:
            ``list[dict]`` | ``None``
        """

        if self.headers and (link_header := self.headers.get("link")):
            return parse_link_header(link_header)

    @property
    def reason(self) -> str:
        """Returns the reason phrase for the HTTP status code"""

        return HTTPStatus.get_description(self.status_code) or "Unknown"

    @property
    def ok(self) -> bool:
        """Checks if the request is successful and with no errors"""
        return bool(self)

    @property
    def verbose(self) -> str:
        """Raw verbose/debug output from libcurl (only when ``verbose=True`` on the request)"""
        return (
            self.__verbose.decode("utf-8", errors="replace") if self.__verbose else ""
        )

    @property
    def history(self) -> list[History] | None:
        """History of requests that led to this response (parsed on first access)"""
        if self.__history is None:
            self.__history = self.__build_history()
        return self.__history

    @history.setter
    def history(self, value: list[History] | None) -> None:
        self.__history = value

    def __build_history(self) -> list[History] | None:
        if self.headers is None:
            return None

        if self.redirect_count > 0 and self.__raw_headers:
            history = Headers.parse_history(self.__raw_headers)
            self.headers = history.pop(-1).headers
            return history

        return [
            History(
                url=self.headers.get("location"),
                http_version=self.__hist_http_version,
                headers=self.headers,
                status_code=self.__hist_status_code,
            )
        ]

    @property
    def trailers(self) -> Headers | None:
        """HTTP trailers received after the body (parsed on first access; ``None`` when there is no HTTP response)"""
        if self.headers is None:
            return None

        if self.__trailers is None:
            self.__trailers = Headers.parse_trailers(self.__trailer_bytes)

        return self.__trailers

    @property
    def cookies(self) -> dict[str, str]:
        """Returns cookies set by the server (from ``Set-Cookie`` headers)

        Collects cookies from all responses in the redirect chain.
        If multiple ``Set-Cookie`` headers set the same cookie name, the last value wins.

        Returns:
            ``dict[str, str]``
        """
        cookies = {}
        chain = [entry.headers for entry in self.history or ()]

        if self.redirect_count > 0:
            chain.append(self.headers)  # the history only has the redirects

        for headers in chain:
            if not headers:
                continue

            raw = headers.get("set-cookie")
            if raw is None:
                continue

            values = raw if isinstance(raw, list) else [raw]

            for header in values:
                if "=" in header:
                    name = header.split("=", 1)[0].strip()
                    value = header.split(";", 1)[0].split("=", 1)[1].strip()
                    if name:
                        cookies[name] = value

        return cookies

    @property
    def is_redirect(self) -> bool:
        """True if this response is a redirect"""

        if self.status_code == -1 or not self.headers:
            return False

        return (
            self.status_code in (300, 301, 302, 303, 307, 308)
            and "location" in self.headers
        )

    @property
    def is_permanent_redirect(self) -> bool:
        """True if this response is a permanent redirect"""

        if self.status_code == -1:
            return False

        return self.status_code in (301, 308)

    @property
    def charset(self) -> str | None:
        """Return the response's declared character encoding, if any."""

        content_type = self.headers.get("content-type") if self.headers else None

        if not content_type or ";" not in content_type:
            return None

        return _declared_charset(content_type)

    @property
    def text(self) -> str | None:
        """Decodes content using its declared charset, or UTF-8 by default

        Returns:
            ``str``
        """

        if self.status_code != -1:
            charset = self.charset

            return self.__response.decode(
                encoding=_response_encoding(charset) if charset else "utf-8"
            )

    def decode(self, encoding: str) -> str | None:
        """Decodes the response content as a string using the specified encoding

        Parameters:
            encoding (``str``):
                The encoding to use for decoding

        Returns:
            ``str``
        """

        if self.status_code != -1:
            return self.__response.decode(encoding=encoding)

    def json(self) -> Any:
        """Parses the response content as JSON"""

        if self.status_code != -1:
            return json_loads(self.__response)

    def raise_for_status(self) -> None:
        """Raises an :class:`redc.exceptions.HTTPError` or :class:`redc.exceptions.CurlError` if the response indicates an error"""

        if self.status_code == -1:
            raise exception_from_code(self.curl_code, self.curl_error_message)

        if 400 <= self.status_code <= 599:
            raise HTTPError(self.status_code, f"{self.status_code}: {self.reason}")

    def __repr__(self) -> str:
        if self.status_code == -1:
            return f"<Response [failed] {self.curl_error_message!r}>"

        return f"<Response [{self.status_code} {self.reason}]>"

    def __bool__(self) -> bool:
        return self.status_code != -1 and 200 <= self.status_code <= 299

    @classmethod
    def from_result(
        cls, result: tuple[Any, ...], *, raise_for_status: bool = False
    ) -> Response:
        return cls(*result, raise_for_status=raise_for_status)
