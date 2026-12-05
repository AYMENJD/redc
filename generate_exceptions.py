#!/usr/bin/env python3
"""Generate redc/exceptions/__init__.py from curl's list of libcurl error codes.

    python generate_exceptions.py

Run it from any directory. It needs beautifulsoup4 and ruff.
"""

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urljoin
from urllib.request import urlopen

from bs4 import BeautifulSoup

URL = "https://curl.se/libcurl/c/libcurl-errors.html"
CURL_DOC_BASE = "https://curl.se/libcurl/c/"

OUTPUT = Path(__file__).resolve().parent / "redc" / "exceptions" / "__init__.py"

ALL_TEMPLATE = """\
__all__ = [
{items}
]
"""

HTTP_ERROR_TEMPLATE = '''\
class HTTPError(Exception):
    r"""HTTP request returned an unsuccessful status code"""

    status_code: int
    response: object | None

    def __init__(
        self,
        status_code: int,
        message: str | None = None,
        response: object | None = None,
    ) -> None:
        self.status_code = int(status_code)
        self.response = response

        if message is None:
            message = f"HTTP {self.status_code}"

        super().__init__(message)

    @property
    def is_client_error(self) -> bool:
        return 400 <= self.status_code < 500

    @property
    def is_server_error(self) -> bool:
        return 500 <= self.status_code < 600

    def __str__(self) -> str:
        return self.__repr__()

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"status_code={self.status_code}, "
            f"message={self.args[0]!r})"
        )
'''

FILE_TEMPLATE = '''\
r"""RedC exceptions"""
{all}


{http_error}

{base_class}

{unknown_error}

{exceptions}

{code_map}

{helper}

'''

BASE_CLASS_TEMPLATE = '''\
class CurlError(Exception):
    r"""Base class for all libcurl CURLcode errors"""

    code: int
    message: str

    def __init__(self, message: str | None = None, code: int | None = None) -> None:
        if code is not None:
            self.code = code

        if message is None:
            message = self.message

        super().__init__(message)
'''

UNKNOWN_ERROR_TEMPLATE = '''\
class UnknownError(CurlError):
    r"""Unknown libcurl error code"""

    message = "Unknown libcurl error"

    def __init__(self, code: int, message: str | None = None) -> None:
        super().__init__(message=message, code=code)
'''

EXCEPTION_TEMPLATE = '''\
class {class_name}(CurlError):
    """{doc}"""

    code = {code}
    message = "{message}"
'''

CODE_MAP_TEMPLATE = """\
__CODE_TO_EXCEPTION = {{
{items}
}}
"""

HELPER_TEMPLATE = """\
def exception_from_code(code: int, message: str | None = None) -> CurlError | None:
    if code == 0:
        return None

    exc_cls = __CODE_TO_EXCEPTION.get(code)
    if exc_cls is None:
        return UnknownError(code=code, message=message)

    return exc_cls(message=message)
"""


def exception_name(curl_name: str) -> str:
    """CURLE_UNSUPPORTED_PROTOCOL becomes UnsupportedProtocolError.

    A few curl names already end in ERROR. Those keep one: CURLE_RECV_ERROR
    becomes RecvError, not RecvErrorError.
    """
    words = curl_name.removeprefix("CURLE_").lower().split("_")
    name = "".join(word.capitalize() for word in words)

    return name if name.endswith("Error") else f"{name}Error"


def string_literal(text: str) -> str:
    """Escape the text for inside a double-quoted string."""
    return text.replace("\\", "\\\\").replace('"', '\\"')


def html_to_markdown(tag) -> str:
    for link in tag.find_all("a"):
        href = urljoin(CURL_DOC_BASE, link.get("href", ""))
        link.replace_with(f"[{link.get_text(strip=True)}]({href})")

    text = re.sub(r"\s+", " ", tag.get_text()).strip()
    return text[:-1] if text.endswith(".") else text


def fetch_html() -> str:
    with urlopen(URL, timeout=30) as response:
        return response.read().decode("utf-8", errors="replace")


def parse_errors(html: str) -> list:
    """Every CURLE_* code of the page, in page order, as (name, code, explanation)."""
    anchor = BeautifulSoup(html, "html.parser").find("a", {"name": "CURLcode"})
    if anchor is None:
        raise RuntimeError("CURLcode section not found")

    errors = []
    title = None  # the (name, code) of a title still waiting for its explanation
    paragraph = anchor.find_next("p")

    while paragraph is not None:
        span = paragraph.find("span", class_="nroffip")
        if span is None:
            if title is not None:
                errors.append((*title, html_to_markdown(paragraph)))
                title = None
        else:
            text = span.get_text(strip=True)
            if text.startswith("CURLM_"):
                break  # the multi handle codes are a separate section

            match = re.match(r"(CURLE_[A-Z0-9_]+)\s+\((\d+)\)", text)
            if match and match.group(1) != "CURLE_OK":
                title = (match.group(1), int(match.group(2)))

        paragraph = paragraph.find_next_sibling("p")

    return errors


def generate_all(errors) -> str:
    items = [
        '    "HTTPError",',
        '    "CurlError",',
        '    "UnknownError",',
    ]

    for name, _, _ in errors:
        items.append(f'    "{exception_name(name)}",')

    items.append('    "exception_from_code",')

    return ALL_TEMPLATE.format(items="\n".join(items))


def generate_exceptions(errors) -> str:
    blocks = []

    for name, code, message in errors:
        literal = string_literal(message)
        blocks.append(
            EXCEPTION_TEMPLATE.format(
                class_name=exception_name(name),
                code=code,
                doc=literal,
                message=literal,
            )
        )

    return "\n\n".join(blocks)


def generate_code_map(errors) -> str:
    items = []

    for name, code, _ in errors:
        items.append(f"    {code}: {exception_name(name)},")

    return CODE_MAP_TEMPLATE.format(items="\n".join(items))


def ruff(source: str) -> str:
    """Apply ruff's fixes, then its formatter."""
    command = [sys.executable, "-m", "ruff"]
    for args in (["check", "--fix-only"], ["format"]):
        result = subprocess.run(
            [*command, *args, "--stdin-filename", str(OUTPUT), "-"],
            input=source,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            check=True,
        )
        source = result.stdout

    return source


def main():
    errors = parse_errors(fetch_html())
    if len(errors) < 50:
        raise RuntimeError(
            f"found only {len(errors)} error codes, the page layout must have changed"
        )

    content = FILE_TEMPLATE.format(
        http_error=HTTP_ERROR_TEMPLATE.rstrip(),
        base_class=BASE_CLASS_TEMPLATE.rstrip(),
        unknown_error=UNKNOWN_ERROR_TEMPLATE.rstrip(),
        exceptions=generate_exceptions(errors),
        code_map=generate_code_map(errors),
        helper=HELPER_TEMPLATE.rstrip(),
        all=generate_all(errors),
    )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(ruff(content), encoding="utf-8")

    print(f"Generated {OUTPUT} with {len(errors)} Curlcode exceptions")


if __name__ == "__main__":
    main()
