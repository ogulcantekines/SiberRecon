from __future__ import annotations

import pytest

from siberrecon.fingerprint import (
    MAX_BANNER_LENGTH,
    _http_request,
    identify,
    parse_http,
    parse_mysql,
    sanitize,
)
from siberrecon.lab import mysql_greeting
from siberrecon.models import Target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"),
        (b"\r\n\r\n  220   welcome  \r\nsecond line", "220 welcome"),
        (b"\x1b[31mred\x1b[0m text", "red text"),  # ANSI colours
        (b"\x1b]0;pwned\x07title", "title"),  # OSC: would rename the terminal window
        (b"bell\x07 and nul\x00", "bell and nul"),
        (b"\xff\xfe broken utf-8", "broken utf-8"),
        ("unicode is fine: café", "unicode is fine: café"),
        (b"", None),
        (b"\x00\x01\x02", None),
        (None, None),
    ],
)
def test_sanitize(raw: bytes | str | None, expected: str | None) -> None:
    assert sanitize(raw) == expected


def test_sanitize_truncates_long_banners() -> None:
    banner = sanitize(b"A" * 1000)
    assert banner is not None
    assert len(banner) == MAX_BANNER_LENGTH
    assert banner.endswith("…")


@pytest.mark.parametrize(
    ("data", "service", "banner"),
    [
        (b"SSH-2.0-OpenSSH_7.4\r\n", "ssh", "SSH-2.0-OpenSSH_7.4"),
        (b"220 (vsFTPd 3.0.3)\r\n", "ftp", "220 (vsFTPd 3.0.3)"),
        (b"220 ftp.example.com ESMTP Postfix\r\n", "smtp", "220 ftp.example.com ESMTP Postfix"),
        (b"+OK Dovecot ready.\r\n", "pop3", "+OK Dovecot ready."),
        (b"* OK [CAPABILITY IMAP4rev1] ready\r\n", "imap", "* OK [CAPABILITY IMAP4rev1] ready"),
        (b"+PONG\r\n", "redis", "+PONG"),
        (b"-NOAUTH Authentication required.\r\n", "redis", "-NOAUTH Authentication required."),
        (b"RFB 003.008\n", "vnc", "RFB 003.008"),
        (b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27", "telnet", None),
        (b"\xff\xfb\x01\xff\xfa\x18\x01\xff\xf0Ubuntu login: ", "telnet", "Ubuntu login:"),
        (b"VERSION 1.6.21\r\n", "memcached", "VERSION 1.6.21"),
        (b"AMQP\x00\x00\x09\x01", "amqp", "AMQP"),
        (b"something else\r\n", None, "something else"),
        (b"", None, None),
    ],
)
def test_identify(data: bytes, service: str | None, banner: str | None) -> None:
    found = identify(data)
    assert found.service == service
    assert found.banner == banner


def test_identify_http() -> None:
    found = identify(
        b"HTTP/1.1 301 Moved Permanently\r\nServer: nginx/1.24.0\r\n"
        b"Location: https://example.com/\r\nX-Powered-By: PHP/8.3\r\n\r\nbody"
    )
    assert found.service == "http"
    assert found.banner == "301 Moved Permanently · nginx/1.24.0"
    assert found.http is not None
    assert found.http.status == 301
    assert found.http.location == "https://example.com/"
    assert found.http.powered_by == "PHP/8.3"


def test_parse_http_rejects_other_protocols() -> None:
    assert parse_http(b"SSH-2.0-OpenSSH\r\n") is None
    assert parse_http(b"") is None
    minimal = parse_http(b"HTTP/1.0 204\r\n\r\n")
    assert minimal is not None
    assert minimal.summary == "204"


def test_parse_mysql_greeting() -> None:
    assert parse_mysql(mysql_greeting("8.0.36")) == "MySQL 8.0.36"
    assert identify(mysql_greeting("10.11.6-MariaDB")).service == "mysql"


def test_parse_mysql_error_packet() -> None:
    message = b"Host '10.0.0.2' is not allowed to connect to this MySQL server"
    payload = b"\xff\x6a\x04" + message
    packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    assert parse_mysql(packet) == f"MySQL error: {message.decode()}"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x05\x00\x00\x01abcde",  # sequence id must be 0
        b"\xff\x00\x00\x00\x0aabc",  # announced length exceeds the data
        b"\x04\x00\x00\x00\x0a5.7\xff",  # version without NUL terminator
    ],
)
def test_parse_mysql_rejects_garbage(data: bytes) -> None:
    assert parse_mysql(data) is None


@pytest.mark.parametrize(
    ("target", "port", "host_header"),
    [
        (Target("example.com", "93.184.215.14"), 80, "Host: example.com\r\n"),
        (Target("example.com", "93.184.215.14"), 8080, "Host: example.com:8080\r\n"),
        (Target("::1", "::1"), 443, "Host: [::1]\r\n"),
        (Target("bücher.de", "10.0.0.1"), 80, "Host: 10.0.0.1\r\n"),
    ],
)
def test_http_request(target: Target, port: int, host_header: str) -> None:
    request = _http_request(target, port).decode()
    assert request.startswith("HEAD / HTTP/1.1\r\n")
    assert host_header in request
    assert request.endswith("\r\n\r\n")
