"""Service fingerprinting: greetings, protocol probes and TLS inspection.

Everything a remote service sends back is untrusted input. Raw bytes only
become text through :func:`sanitize`, which strips terminal escape sequences
and control characters and caps the length, so a hostile banner cannot
inject anything into the terminal or into a report.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import cache
from typing import Any

from siberrecon import __version__
from siberrecon.models import HTTPInfo, SSHInfo, Target, TLSInfo
from siberrecon.ports import lookup, resolve_service
from siberrecon.sshprobe import ssh_algorithms
from siberrecon.tlsprobe import legacy_protocols, weak_cipher_suites

MAX_BANNER_LENGTH = 120
READ_LIMIT = 4096

# CSI (ESC [ ... final byte), OSC (ESC ] ... BEL or ST) and two-character escapes.
_ESCAPE_SEQUENCE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|.)", re.DOTALL
)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f�]")
_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b[ \t]*(.*)")
# RFC 6797 section 6.1.1: max-age = delta-seconds, optionally quoted. Ten digits are
# more than three centuries; a longer number is not a real setting.
_HSTS_MAX_AGE = re.compile(r'(?:^|;)\s*max-age\s*=\s*"?(\d{1,10})"?\s*(?:;|$)', re.IGNORECASE)
_MEDIA_TYPE = re.compile(r"[a-z0-9.+-]+/[a-z0-9.+-]+")
# Telnet commands: IAC SB ... IAC SE, IAC WILL/WONT/DO/DONT <option>, or IAC <command>.
# Option codes are arbitrary bytes, many of them printable, so they must go before decoding.
_TELNET_COMMAND = re.compile(rb"\xff(?:\xfa.*?\xff\xf0|[\xfb-\xfe].|[\xf0-\xff])", re.DOTALL)

# First-response signatures, tried in order. SMTP goes before FTP because both
# greet with "220" and a mail server may be called something like ftp.example.com.
_SIGNATURES: tuple[tuple[re.Pattern[bytes], str], ...] = (
    (re.compile(rb"SSH-\d"), "ssh"),
    (re.compile(rb"220[ -][^\r\n]*(?:SMTP|Postfix|Exim|Sendmail)", re.IGNORECASE), "smtp"),
    (re.compile(rb"220[ -][^\r\n]*(?:FTP|FileZilla)", re.IGNORECASE), "ftp"),
    (re.compile(rb"\+OK"), "pop3"),
    (re.compile(rb"\* OK"), "imap"),
    (re.compile(rb"\+PONG|-NOAUTH|-DENIED"), "redis"),
    (re.compile(rb"RFB \d{3}\.\d{3}"), "vnc"),
    (re.compile(rb"\xff[\xfb-\xfe]"), "telnet"),  # IAC WILL/WONT/DO/DONT negotiation
    (re.compile(rb"VERSION \d"), "memcached"),
    (re.compile(rb"AMQP"), "amqp"),
)

# Harmless, read-only probes for services that wait for the client to speak first.
# Anything without a dedicated probe gets an HTTP HEAD request.
_PROBES: dict[str, bytes] = {
    "redis": b"PING\r\n",
    "memcached": b"version\r\n",
}


@dataclass(frozen=True, slots=True)
class Identification:
    """Protocol recognised from a service's first response."""

    service: str | None
    banner: str | None
    http: HTTPInfo | None = None


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """Everything fingerprinting learned about an open port."""

    service: str
    banner: str | None = None
    http: HTTPInfo | None = None
    tls: TLSInfo | None = None
    ssh: SSHInfo | None = None


def fingerprint(sock: socket.socket, target: Target, port: int, timeout: float) -> Fingerprint:
    """Identify the service behind an open port.

    *sock* is the scanner's freshly connected socket. Ports that normally speak
    TLS get a TLS session of their own instead, so the certificate can be
    inspected and the probe travels over the encrypted channel. They are also
    asked, with hand-built handshakes, whether they still accept SSL 3.0, TLS 1.0
    or TLS 1.1 and insecure or weak cipher suites. SSH services are asked which
    algorithms they offer.
    """
    known = lookup(port)
    tls: TLSInfo | None = None
    if known is not None and known.tls:
        tls, stream = inspect_tls(target, port, timeout)
        if stream is not None:
            with stream:
                found = identify(_converse(stream, target, port, timeout))
            service = resolve_service(port, found.service, tls=True)
            tls = _with_handshake_probes(tls, target, port, timeout)
            return Fingerprint(service, found.banner, found.http, tls)
        tls = _with_handshake_probes(tls, target, port, timeout)
    found = identify(_converse(sock, target, port, timeout))
    service = resolve_service(port, found.service)
    ssh = ssh_algorithms(target, port, timeout) if service == "ssh" else None
    return Fingerprint(service, found.banner, found.http, tls, ssh)


def identify(data: bytes) -> Identification:
    """Recognise the protocol behind a service's first response."""
    if not data:
        return Identification(None, None)
    http = parse_http(data)
    if http is not None:
        return Identification("http", http.summary, http)
    mysql = parse_mysql(data)
    if mysql is not None:
        return Identification("mysql", mysql)
    service = next((name for pattern, name in _SIGNATURES if pattern.match(data)), None)
    if service == "telnet":
        data = _TELNET_COMMAND.sub(b"", data)
    return Identification(service, sanitize(data))


def sanitize(data: bytes | str | None, limit: int = MAX_BANNER_LENGTH) -> str | None:
    """Turn untrusted bytes into a short, printable, single-line string."""
    if not data:
        return None
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    text = _ESCAPE_SEQUENCE.sub("", text)
    line = next((ln for ln in text.splitlines() if _CONTROL_CHARS.sub("", ln).strip()), "")
    clean = " ".join(_CONTROL_CHARS.sub(" ", line).split())
    if len(clean) > limit:
        clean = clean[: limit - 1].rstrip() + "…"
    return clean or None


def parse_http(data: bytes) -> HTTPInfo | None:
    """Parse the status line, a few telling headers and the security headers."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.splitlines()
    match = _STATUS_LINE.match(lines[0]) if lines else None
    if match is None:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator:
            headers.setdefault(name.strip().lower(), value.strip())
    return HTTPInfo(
        status=int(match[1]),
        reason=sanitize(match[2]) or "",
        server=sanitize(headers.get("server")),
        powered_by=sanitize(headers.get("x-powered-by")),
        location=sanitize(headers.get("location")),
        content_type=_media_type(headers.get("content-type")),
        hsts_max_age=_hsts_max_age(headers.get("strict-transport-security")),
        csp="content-security-policy" in headers,
        frame_protection=(
            headers.get("x-frame-options", "").strip().lower() in ("deny", "sameorigin")
            or "frame-ancestors" in headers.get("content-security-policy", "").lower()
        ),
        nosniff=headers.get("x-content-type-options", "").strip().lower() == "nosniff",
    )


def _media_type(value: str | None) -> str | None:
    """``text/html`` out of ``text/html; charset=UTF-8``; ``None`` for anything else."""
    media_type = (value or "").split(";")[0].strip().lower()
    return media_type if _MEDIA_TYPE.fullmatch(media_type) else None


def _hsts_max_age(value: str | None) -> int | None:
    """The max-age of a Strict-Transport-Security header: ``None`` without the header,
    0 when it has no valid max-age (browsers then ignore it)."""
    if value is None:
        return None
    match = _HSTS_MAX_AGE.search(value)
    return int(match[1]) if match else 0


def parse_mysql(data: bytes) -> str | None:
    """Extract the server version (or error) from a MySQL/MariaDB greeting packet."""
    # Packet layout: 3-byte little-endian payload length, 1-byte sequence id, payload.
    if len(data) < 6 or data[3] != 0:
        return None
    length = int.from_bytes(data[:3], "little")
    if length < 2 or length + 4 > len(data):
        return None
    payload = data[4 : 4 + length]
    if payload[0] == 0x0A:  # protocol v10 handshake: NUL-terminated version string
        version, terminator, _ = payload[1:].partition(b"\x00")
        if terminator and version.isascii() and version.decode().isprintable():
            return f"MySQL {version.decode()}"
    elif payload[0] == 0xFF and length > 3:  # error packet, e.g. "Host ... is not allowed"
        message = payload[3:]
        if message.startswith(b"#"):  # skip the SQLSTATE marker
            message = message[6:]
        text = sanitize(message)
        return f"MySQL error: {text}" if text else None
    return None


def inspect_tls(
    target: Target, port: int, timeout: float
) -> tuple[TLSInfo | None, ssl.SSLSocket | None]:
    """Negotiate TLS and judge the server's certificate.

    Returns the TLS facts plus an open TLS stream for further probing; both are
    ``None`` when the port does not speak TLS. A verifying handshake is tried
    first. If the certificate fails verification, a second, non-verifying
    handshake still reveals the protocol version and cipher.
    """
    server_name = target.host if target.is_hostname else None
    try:
        context = _verifying_context(check_hostname=server_name is not None)
        stream = _handshake(context, target, port, server_name, timeout)
    except ssl.SSLCertVerificationError as exc:
        problem: str | None = exc.verify_message or str(exc)  # e.g. "self-signed certificate"
    except ssl.SSLError:
        problem = None  # plaintext service, or a handshake we cannot complete
    except OSError:
        return None, None
    else:
        return _describe(stream, trusted=True), stream

    try:
        stream = _handshake(_inspection_context(), target, port, server_name, timeout)
    except OSError:  # includes ssl.SSLError
        if problem is not None:  # it is TLS: verification already got that far
            return TLSInfo(trusted=False, verify_error=sanitize(problem)), None
        return None, None
    return _describe(stream, trusted=False, problem=problem), stream


def _with_handshake_probes(
    tls: TLSInfo | None, target: Target, port: int, timeout: float
) -> TLSInfo | None:
    """Add what the hand-built handshakes found to what the TLS inspection found.

    A server that speaks nothing newer than TLS 1.1, or only weak cipher suites, fails
    the inspection, because the local OpenSSL refuses those. The hand-built handshakes
    still reach it, and then they are the only TLS evidence there is.
    """
    legacy = legacy_protocols(target, port, timeout)
    ciphers = weak_cipher_suites(target, port, timeout)
    if not legacy and ciphers.version is None:
        return tls
    if tls is None:
        # The newest version seen: the cipher probe offers TLS 1.2, the others less.
        tls = TLSInfo(version=ciphers.version or legacy[-1])
    return replace(
        tls,
        legacy_protocols=legacy,
        insecure_ciphers=ciphers.insecure,
        weak_ciphers=ciphers.weak,
    )


def _converse(sock: socket.socket, target: Target, port: int, timeout: float) -> bytes:
    """Collect a service's first response: its greeting, or its answer to a probe."""
    known = lookup(port)
    if known is None or not known.http:  # give the service a chance to greet first
        greeting = _receive(sock, timeout)
        if greeting:
            return greeting
    probe = _PROBES.get(known.name) if known else None
    try:
        sock.sendall(probe or _http_request(target, port))
    except OSError:
        return b""
    return _receive(sock, timeout, until=None if probe else b"\r\n\r\n")


def _receive(sock: socket.socket, timeout: float, until: bytes | None = None) -> bytes:
    """Read up to READ_LIMIT bytes within *timeout* seconds.

    Without *until*, return as soon as the first chunk arrives (greetings are
    short); with it, keep reading until the marker shows up.
    """
    deadline = time.monotonic() + timeout
    buffer = bytearray()
    while len(buffer) < READ_LIMIT:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(READ_LIMIT - len(buffer))
        except OSError:  # timeout, reset, TLS alert...
            break
        if not chunk:
            break
        buffer += chunk
        if until is None or until in buffer:
            break
    return bytes(buffer)


def _http_request(target: Target, port: int) -> bytes:
    host = target.host if target.host.isascii() else target.address
    if ":" in host:
        host = f"[{host}]"  # IPv6 literal
    if port not in (80, 443):
        host = f"{host}:{port}"
    return (
        f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SiberRecon/{__version__}\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


def _handshake(
    context: ssl.SSLContext, target: Target, port: int, server_name: str | None, timeout: float
) -> ssl.SSLSocket:
    raw = socket.create_connection((target.address, port), timeout=timeout)
    try:
        return context.wrap_socket(raw, server_hostname=server_name)
    except BaseException:
        raw.close()
        raise


# Both contexts set their TLS 1.2 floor explicitly: Python's default depends on how it was
# built, and some builds, Fedora's for one, leave it to the system's OpenSSL policy. Older
# versions are tested with hand-built handshakes (see tlsprobe), never through these.
@cache
def _verifying_context(*, check_hostname: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = check_hostname
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@cache
def _inspection_context() -> ssl.SSLContext:
    """Non-verifying context, used only to describe servers that failed verification.

    Nothing but the scanner's own read-only probe is ever sent over it.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _describe(stream: ssl.SSLSocket, *, trusted: bool, problem: str | None = None) -> TLSInfo:
    cipher = stream.cipher()
    # getpeercert() only returns the parsed certificate after successful verification.
    cert: dict[str, Any] = dict(stream.getpeercert() or {}) if trusted else {}
    not_after = cert.get("notAfter")
    return TLSInfo(
        version=stream.version(),
        cipher=cipher[0] if cipher else None,
        trusted=trusted,
        verify_error=sanitize(problem),
        subject=_name_attribute(cert.get("subject", ()), "commonName"),
        issuer=_name_attribute(cert.get("issuer", ()), "organizationName")
        or _name_attribute(cert.get("issuer", ()), "commonName"),
        not_after=(
            datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC)
            if isinstance(not_after, str)
            else None
        ),
    )


def _name_attribute(name: Any, attribute: str) -> str | None:
    """Read one attribute out of getpeercert()'s nested ``((key, value),)`` tuples."""
    for rdn in name:
        for key, value in rdn:
            if key == attribute:
                return sanitize(str(value))
    return None
