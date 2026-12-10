"""Hand-built TLS handshakes for what the local TLS library refuses to speak.

Current OpenSSL builds, and the crypto policies of the distributions that ship them, no
longer negotiate SSL 3.0, TLS 1.0 or TLS 1.1, nor cipher suites such as RC4, 3DES, NULL or
export grade. Asking Python's ``ssl`` module whether a server still accepts them would
therefore only report what the scanning machine allows. Instead SiberRecon writes its own
ClientHello, sends it over a plain TCP socket and reads just enough of the answer to see
which version and cipher suite the server picked. The handshake is never completed: no
keys are exchanged and no application data is sent.

The record and message layouts follow RFC 5246 (TLS 1.2). Its ClientHello and ServerHello
are byte-compatible with the ones of SSL 3.0, TLS 1.0 and TLS 1.1. Cipher suite numbers
and names come from the IANA TLS Cipher Suites registry.
"""

from __future__ import annotations

import os
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass

from siberrecon.models import Target

# Record layer content types and handshake message types.
ALERT = 0x15
HANDSHAKE = 0x16
CLIENT_HELLO = 0x01
SERVER_HELLO = 0x02

# Protocol versions as they appear on the wire: major version 3, minor version 0-3.
SSL3 = 0x0300
TLS1_0 = 0x0301
TLS1_1 = 0x0302
TLS1_2 = 0x0303
LEGACY_VERSIONS: dict[int, str] = {SSL3: "SSLv3", TLS1_0: "TLSv1.0", TLS1_1: "TLSv1.1"}
VERSION_NAMES: dict[int, str] = {**LEGACY_VERSIONS, TLS1_2: "TLSv1.2"}

# Not a real cipher suite: listing it says "I support secure renegotiation" (RFC 5746).
RENEGOTIATION_SCSV = 0x00FF

# What a client from the TLS 1.0 era offered, so that a server that still speaks an old
# version finds a suite it accepts: forward-secret, plain RSA, 3DES and RC4 suites.
LEGACY_CIPHER_SUITES: tuple[int, ...] = (
    0xC014,  # TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0xC013,  # TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xC00A,  # TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xC009,  # TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0x0039,  # TLS_DHE_RSA_WITH_AES_256_CBC_SHA
    0x0033,  # TLS_DHE_RSA_WITH_AES_128_CBC_SHA
    0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
    0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x0084,  # TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
    0x0041,  # TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
    0xC012,  # TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
    0x0016,  # TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
    0x000A,  # TLS_RSA_WITH_3DES_EDE_CBC_SHA
    0x0005,  # TLS_RSA_WITH_RC4_128_SHA
    0x0004,  # TLS_RSA_WITH_RC4_128_MD5
    RENEGOTIATION_SCSV,
)

# Cipher suites that protect nothing: no encryption (NULL), no server authentication
# (anon, open to a man in the middle), 40- and 56-bit export keys (FREAK, Logjam) or
# single DES with its 56-bit key.
INSECURE_CIPHER_SUITES: dict[int, str] = {
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC00B: "TLS_ECDH_RSA_WITH_NULL_SHA",
    0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
    0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
    0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
    0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
    0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA",
    0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA",
    0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
}

# Cipher suites that still encrypt, but too weakly: RC4 (biased keystream, prohibited by
# RFC 7465) and 3DES (64-bit blocks, the Sweet32 attack).
WEAK_CIPHER_SUITES: dict[int, str] = {
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x000D: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
}

# Elliptic curves for the ECDHE suites: x25519, secp256r1, secp384r1.
_GROUPS = (0x001D, 0x0017, 0x0018)

# Signature algorithms a TLS 1.2 hello has to list (RFC 5246, 7.4.1.4.1): RSA-PSS,
# RSA PKCS#1 and ECDSA with SHA-256/384/512, and SHA-1 for the oldest servers.
_SIGNATURE_ALGORITHMS = (
    0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0201, 0x0203,
)  # fmt: skip

# The ServerHello is the first message of the first record, so a few hundred bytes are
# enough even when the server packs its certificate chain into the same record.
_READ_LIMIT = 1024


@dataclass(frozen=True, slots=True)
class ServerHello:
    """The server's answer to a ClientHello: the version and cipher suite it picked."""

    version: int
    cipher_suite: int


@dataclass(frozen=True, slots=True)
class Alert:
    """A TLS alert, e.g. level 2 (fatal) with description 70 (protocol_version)."""

    level: int
    description: int


@dataclass(frozen=True, slots=True)
class CipherSuites:
    """The insecure and weak cipher suites a server agreed to, by IANA name."""

    insecure: tuple[str, ...] = ()
    weak: tuple[str, ...] = ()
    version: str | None = None  # the protocol version the server used to accept them


def client_hello(
    version: int,
    *,
    server_name: bytes | None = None,
    cipher_suites: Iterable[int] = LEGACY_CIPHER_SUITES,
    random: bytes | None = None,
) -> bytes:
    """Build a complete ClientHello record that offers *version* and nothing newer.

    *server_name* is sent as SNI. SSL 3.0 predates extensions, so its hello carries
    none, and only a TLS 1.2 hello lists signature algorithms. *random* is the 32-byte
    client random; it is generated when not given.
    """
    if random is None:
        random = os.urandom(32)
    if len(random) != 32:
        raise ValueError("the client random must be 32 bytes long")
    body = (
        _u16(version)
        + random
        + _vector(b"", 1)  # session id: empty, nothing to resume
        + _vector(b"".join(_u16(suite) for suite in cipher_suites), 2)
        + _vector(b"\x00", 1)  # compression methods: only "null"
    )
    if version >= TLS1_0:
        body += _vector(_extensions(version, server_name), 2)
    handshake = bytes([CLIENT_HELLO]) + _vector(body, 3)
    # The record layer says TLS 1.0 at most: some old servers drop a record with a newer
    # version before they read the hello inside it.
    return bytes([HANDSHAKE]) + _u16(min(version, TLS1_0)) + _vector(handshake, 2)


def parse_server_response(data: bytes) -> ServerHello | Alert | None:
    """Read the server's first record: a ServerHello, an alert, or ``None``.

    ``None`` covers anything that is not a TLS answer, and a record that is still
    incomplete, so a caller can keep reading until the answer is clear.
    """
    if len(data) < 5 or data[1] != 3:  # content type, version (major 3), length
        return None
    fragment = data[5 : 5 + int.from_bytes(data[3:5], "big")]
    if data[0] == ALERT:
        return Alert(fragment[0], fragment[1]) if len(fragment) >= 2 else None
    if data[0] != HANDSHAKE or len(fragment) < 4 or fragment[0] != SERVER_HELLO:
        return None
    # Skip the 4-byte handshake header. The ServerHello body starts with the version (2),
    # the server random (32), the session id (1-byte length, up to 32 bytes) and then the
    # chosen cipher suite (2).
    body = fragment[4:]
    if len(body) < 35 or body[0] != 3 or body[34] > 32:
        return None
    suite_at = 35 + body[34]
    if len(body) < suite_at + 2:
        return None
    return ServerHello(
        version=int.from_bytes(body[0:2], "big"),
        cipher_suite=int.from_bytes(body[suite_at : suite_at + 2], "big"),
    )


def legacy_protocols(target: Target, port: int, timeout: float) -> tuple[str, ...]:
    """The legacy versions (SSLv3, TLSv1.0, TLSv1.1) that the service still negotiates.

    Each version gets its own connection and a hello that offers only that version. It
    counts as accepted only when the server answers with a ServerHello for exactly that
    version; an alert, a different version, silence or a closed connection mean no.
    """
    server_name = _server_name(target)
    accepted: list[str] = []
    for version, name in LEGACY_VERSIONS.items():
        hello = client_hello(version, server_name=server_name)
        answer = _exchange(target, port, hello, timeout)
        if isinstance(answer, ServerHello) and answer.version == version:
            accepted.append(name)
    return tuple(accepted)


def weak_cipher_suites(target: Target, port: int, timeout: float) -> CipherSuites:
    """The insecure and weak cipher suites that the service still agrees to.

    The hello offers TLS 1.2 and nothing but insecure and weak suites, so a server that
    answers with a ServerHello has picked one of them. That suite is recorded and left
    out of the next offer, until the server refuses or nothing is left. A server that
    accepts none of them costs a single connection.
    """
    server_name = _server_name(target)
    remaining = {**INSECURE_CIPHER_SUITES, **WEAK_CIPHER_SUITES}
    insecure: list[str] = []
    weak: list[str] = []
    version: str | None = None
    while remaining:
        offer = [*remaining, RENEGOTIATION_SCSV]
        hello = client_hello(TLS1_2, server_name=server_name, cipher_suites=offer)
        answer = _exchange(target, port, hello, timeout)
        if not isinstance(answer, ServerHello) or answer.cipher_suite not in remaining:
            break  # refused, or an answer no correct server gives
        name = remaining.pop(answer.cipher_suite)
        if answer.cipher_suite in INSECURE_CIPHER_SUITES:
            insecure.append(name)
        else:
            weak.append(name)
        version = VERSION_NAMES.get(answer.version, version)
    return CipherSuites(tuple(insecure), tuple(weak), version)


def _exchange(
    target: Target, port: int, hello: bytes, timeout: float
) -> ServerHello | Alert | None:
    """Send *hello* on a new connection and return the server's first answer."""
    try:
        with socket.create_connection((target.address, port), timeout=timeout) as sock:
            sock.sendall(hello)
            return _read_answer(sock, timeout)
    except OSError:  # refused, reset, unreachable or timed out
        return None


def _read_answer(sock: socket.socket, timeout: float) -> ServerHello | Alert | None:
    """Read until the first record is understood, the peer stops talking or time runs out."""
    deadline = time.monotonic() + timeout
    buffer = bytearray()
    while len(buffer) < _READ_LIMIT:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(_READ_LIMIT - len(buffer))
        except OSError:  # timeout or reset
            break
        if not chunk:
            break
        buffer += chunk
        answer = parse_server_response(bytes(buffer))
        if answer is not None or buffer[0] not in (ALERT, HANDSHAKE):
            return answer  # understood, or not TLS at all: no point in waiting
    return parse_server_response(bytes(buffer))


def _server_name(target: Target) -> bytes | None:
    """SNI for hostname targets. RFC 6066 does not allow IP addresses as server names."""
    if not target.is_hostname:
        return None
    try:
        return target.host.encode("idna")
    except UnicodeError:
        return None


def _extensions(version: int, server_name: bytes | None) -> bytes:
    extensions = b""
    if server_name:
        entry = b"\x00" + _vector(server_name, 2)  # name type 0: host_name
        extensions += _extension(0x0000, _vector(entry, 2))  # server_name
    groups = b"".join(_u16(group) for group in _GROUPS)
    extensions += _extension(0x000A, _vector(groups, 2))  # supported_groups
    extensions += _extension(0x000B, _vector(b"\x00", 1))  # ec_point_formats: uncompressed
    if version >= TLS1_2:  # older versions must not send it
        algorithms = b"".join(_u16(algorithm) for algorithm in _SIGNATURE_ALGORITHMS)
        extensions += _extension(0x000D, _vector(algorithms, 2))  # signature_algorithms
    return extensions


def _extension(kind: int, data: bytes) -> bytes:
    return _u16(kind) + _vector(data, 2)


def _vector(data: bytes, length_size: int) -> bytes:
    """A TLS variable-length field: the length in *length_size* bytes, then the data."""
    return len(data).to_bytes(length_size, "big") + data


def _u16(value: int) -> bytes:
    return value.to_bytes(2, "big")
