from __future__ import annotations

from email.message import Message
from functools import cached_property, lru_cache
from typing import Any

from .codes import HTTPStatus
from .exceptions import HTTPError, exception_from_code
from .redc_ext import _charset_fast
from .utils import Headers, History, json_loads, parse_link_header


@lru_cache(maxsize=128)
def _declared_charset(content_type: str) -> str | None:
    charset = _charset_fast(content_type)

    if charset is not NotImplemented:
        return charset

    message = Message()
    message["Content-Type"] = content_type

    return message.get_content_charset()


class Response:
    status_code: int
    headers: Headers | None
    history: list[History] | None
    url: str
    http_version: str
    primary_ip: str
    primary_port: int
    local_ip: str
    local_port: int
    redirect_count: int
    dns_time_us: int
    connect_time_us: int
    tls_time_us: int
    first_byte_time_us: int
    redirect_time_us: int
    download_size: int
    download_speed: int
    upload_size: int
    upload_speed: int
    elapsed_us: int
    curl_code: int
    curl_error_message: str

    new_connections: int
    connection_id: int
    queue_time_us: int

    def __init__(
        self,
        status_code: int,
        headers: bytes,
        response: bytes,
        url: str,
        http_version: str,
        primary_ip: str,
        primary_port: int,
        local_ip: str,
        local_port: int,
        redirect_count: int,
        dns_time: int,
        connect_time: int,
        tls_time: int,
        first_byte_time: int,
        redirect_time: int,
        download_size: int,
        download_speed: int,
        upload_size: int,
        upload_speed: int,
        elapsed: int,
        curl_code: int,
        curl_error_message: str,
        verbose_output: bytes,
        parsed_headers: Headers | None = None,
        status_http_version: str = "",
        status_code_from_headers: int = 0,
        trailer_bytes: bytes = b"",
        new_connections: int = 0,
        connection_id: int = -1,
        queue_time: int = 0,
        raise_for_status: bool = False,
    ):
        """Represents an HTTP response of RedC"""

        self.status_code = status_code
        """HTTP response status code; If the value is ``-1``, it indicates a cURL error occurred"""

        self.__history = None
        self.__raw_headers = b""
        self.__trailers = None
        self.__trailer_bytes = b""
        self.__hist_http_version = ""
        self.__hist_status_code = 0

        if parsed_headers is not None:
            # Fast path: the extension already parsed the final header block.
            self.headers = parsed_headers
            """HTTP response headers"""
            self.__raw_headers = headers
            self.__hist_http_version = status_http_version
            self.__hist_status_code = status_code_from_headers
            self.__trailer_bytes = trailer_bytes
        else:
            self.headers = None
            """HTTP response headers"""

            self.__trailer_bytes = b""
            if headers:
                if redirect_count > 0:
                    self.history = Headers.parse_history(headers)
                    self.headers = self.history.pop(-1).headers
                else:
                    # raw block of an older extension: trailers may follow the headers
                    block, self.__trailer_bytes = Headers.split_trailers(headers)
                    last = Headers.parse_last_header(block)
                    self.headers = last.headers
                    self.history = [last]

        self.__response = response

        self.url = url
        """Final effective URL used for the request"""

        self.http_version = http_version
        """Used HTTP version"""

        self.primary_ip = primary_ip
        """IP address of the host this request connected to"""
        self.primary_port = primary_port
        """Port of the host this request connected to"""
        self.local_ip = local_ip
        """Local IP address used for this connection"""
        self.local_port = local_port
        """Local port used for this connection"""

        self.new_connections = new_connections
        """Number of successful new connections made during the transfer"""
        self.connection_id = connection_id
        """Final connection ID within the client, or -1 when unavailable"""
        self.queue_time_us = queue_time
        """Time spent queued for a connection, in microseconds"""

        self.redirect_count = redirect_count
        """Number of redirects followed"""

        self.dns_time_us = dns_time
        """DNS lookup time in microseconds"""

        self.connect_time_us = connect_time
        """TCP connect time in microseconds"""

        self.tls_time_us = (
            tls_time - connect_time if tls_time and tls_time >= connect_time else 0
        )
        """TLS handshake time in microseconds"""

        self.first_byte_time_us = first_byte_time
        """Time until the first response byte, in microseconds, from the start of the transfer"""

        self.redirect_time_us = redirect_time
        """Time spent following redirects before the final transfer, in microseconds"""

        self.download_size = download_size
        """Total number of bytes downloaded"""

        self.download_speed = download_speed
        """Average download speed in bytes per second"""

        self.upload_size = upload_size
        """Total number of bytes uploaded"""

        self.upload_speed = upload_speed
        """Average upload speed in bytes per second"""

        self.elapsed_us = elapsed
        """Elapsed time in microseconds"""

        self.curl_code = curl_code
        """CURL return code"""
        self.curl_error_message = curl_error_message
        """CURL error message"""

        self.__verbose = verbose_output

        if raise_for_status:
            self.raise_for_status()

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
            return self.__response.decode(encoding=self.charset or "utf-8")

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
