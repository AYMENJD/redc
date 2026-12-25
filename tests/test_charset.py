from email.message import Message
from random import Random
from string import ascii_letters, digits

import pytest

import redc.response as response_module
from redc.redc_ext import _charset_fast
from redc.response import Response, _declared_charset
from redc.utils import Headers


def email_charset(value):
    message = Message()
    message["Content-Type"] = value

    return message.get_content_charset()


def assert_matches_email(value):
    try:
        expected = email_charset(value)
    except (ValueError, LookupError) as error:
        with pytest.raises(type(error)):
            _declared_charset(value)
    else:
        assert _declared_charset(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("text/plain; charset=UTF-8", "utf-8"),
        ('text/plain; charset="ISO-8859-1"', "iso-8859-1"),
        (" \tTEXT/HTML \t; ChArSeT \t= \tWindows-1252\t ", "windows-1252"),
        ("application/json;charset=utf_8", "utf_8"),
    ],
)
def test_charset_fast_path(value, expected):
    assert _charset_fast(value) == expected
    assert _declared_charset(value) == expected


FALLBACK_HEADERS = [
    "",
    "text/plain",
    "text/plain; boundary=x",
    "text/plain; charset=",
    'text/plain; charset=""',
    'text/plain; charset="utf-8',
    'text/plain; charset="utf\\-8"',
    'text/plain; charset="utf;8"',
    "text/plain; charset=utf-8; charset=ascii",
    'text/plain; foo=";charset=wrong"; charset=UTF-8',
    "text/plain; boundary=x; charset=utf-8",
    "text/plain; charset*=us-ascii''utf-8",
    "text/plain; charset*0=utf-; charset*1=8",
    'text/plain; charset="UTF-8" (comment)',
    "text/plain; charset=utf-8\0",
    "text/plain; charset=utf-8\r\n",
    'text/plain; charset="é"',
    "text/plain; charset=UTK-8",
    "text/plain; charset=\ud800",
    "text/plain; charset=\udfff",
    'text/plain; charset="utf-8", text/html; charset=ascii',
]


@pytest.mark.parametrize("value", FALLBACK_HEADERS)
def test_charset_complex_and_malformed_values_use_fallback(value):
    assert _charset_fast(value) is NotImplemented
    assert_matches_email(value)


def test_charset_matches_email_for_generated_headers():
    random = Random(84726)
    token = ascii_letters + digits + "!#$%&'*+-.^_`|~"

    for _ in range(2000):
        media = random.choice(("text/plain", "application/json", "TEXT/HTML"))
        name = random.choice(("charset", "CHARSET", "ChArSeT"))
        value = "".join(random.choices(token, k=random.randrange(1, 40)))
        whitespace = random.choice(("", " ", "\t"))

        if random.getrandbits(1):
            value = '"' + value + '"'

        header = (
            f"{media};{whitespace}{name}{whitespace}={whitespace}{value}{whitespace}"
        )
        assert _charset_fast(header) == email_charset(header)
        assert _declared_charset(header) == email_charset(header)


def test_charset_matches_email_for_mutated_headers():
    random = Random(9182)
    seeds = ["text/plain; charset=UTF-8", *FALLBACK_HEADERS]
    mutations = "\0\r\n\t ;=\\\"'()*/" + "éK\ud800"

    for _ in range(3000):
        header = random.choice(seeds)
        index = random.randrange(len(header) + 1)
        header = header[:index] + random.choice(mutations) + header[index:]
        result = _charset_fast(header)
        if result is not NotImplemented:
            assert result == email_charset(header)

        assert_matches_email(header)


def test_charset_long_values_and_truncated_inputs():
    for length in (1, 127, 1024, 65536):
        header = 'text/plain; charset="' + "A" * length + '"'
        assert _charset_fast(header) == "a" * length

    header = 'text/plain; charset="UTF-8"'

    for length in range(len(header) + 1):
        value = header[:length]
        assert_matches_email(value)


def test_charset_fast_path_avoids_message_construction(monkeypatch):
    _declared_charset.cache_clear()

    def unexpected_message():
        pytest.fail("Simple charsets must not construct an email Message")

    monkeypatch.setattr(response_module, "Message", unexpected_message)
    assert _declared_charset("text/plain; charset=UTF-8") == "utf-8"


def test_charset_cache_is_bounded():
    _declared_charset.cache_clear()

    for i in range(256):
        _declared_charset(f"application/x-format-{i}; charset=UTF-8")

    assert _declared_charset.cache_info().currsize == 128
    _declared_charset("application/x-format-255; charset=UTF-8")
    assert _declared_charset.cache_info().hits == 1


def make_response(header, body):
    response = Response.__new__(Response)
    response.status_code = 200
    response.headers = Headers({"content-type": header})
    response._Response__response = body

    return response


def test_text_uses_current_headers_and_preserves_explicit_decode():
    response = make_response("text/plain; charset=ISO-8859-1", b"caf\xe9")
    assert response.text == "café"
    assert response.decode("latin-1") == "café"

    response.headers = Headers({"content-type": "text/plain; charset=ascii"})

    with pytest.raises(UnicodeDecodeError):
        response.text


def test_text_unknown_encoding_still_raises():
    response = make_response("text/plain; charset=not-a-real-encoding", b"hello")

    with pytest.raises(LookupError):
        response.text


@pytest.mark.parametrize(
    "charset",
    ["punycode", "PunyCode", "idna", "unicode_escape", "raw-unicode-escape", "palmos"],
)
def test_text_rejects_encodings_that_only_python_has(charset):
    response = make_response(f"text/plain; charset={charset}", b"a" * 1000)
    assert response.charset == charset.lower()

    with pytest.raises(LookupError, match="unknown encoding"):
        response.text

    assert response.decode("ascii") == "a" * 1000


def test_charset_remains_lazy_and_skips_headers_without_parameters(monkeypatch):
    def unexpected_parser(value):
        pytest.fail("Parsing should occur only when charset is requested")

    monkeypatch.setattr(response_module, "_charset_fast", unexpected_parser)
    _declared_charset.cache_clear()
    response = make_response("text/plain; charset=UTF-8", b"hello")
    assert response.content == b"hello"

    response.headers = Headers({"content-type": "text/plain"})
    assert response.charset is None
    assert response.text == "hello"
