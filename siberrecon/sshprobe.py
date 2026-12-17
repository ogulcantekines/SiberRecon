"""What an SSH server offers before authentication: its algorithm lists.

Right after the version lines, both ends of an SSH connection send SSH_MSG_KEXINIT: an
unencrypted packet that lists the key exchange, host key, cipher, MAC and compression
algorithms they support, most preferred first (RFC 4253, section 7.1). SiberRecon sends
its own version line, reads the server's KEXINIT and closes the connection. It never
sends a KEXINIT of its own, so no key exchange starts and nothing is authenticated.

An offered algorithm is not necessarily used: in SSH the client's preference decides.
A broken or deprecated entry in the server's list matters because an old or
misconfigured client can still end up using it.
"""

from __future__ import annotations

import re
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass

from siberrecon import __version__
from siberrecon.models import SSHInfo, Target

SSH_MSG_KEXINIT = 20
# RFC 4253 section 4.2: "SSH-protoversion-softwareversion", no spaces or minus signs in
# the software version.
CLIENT_VERSION = f"SSH-2.0-SiberRecon_{__version__}\r\n".encode("ascii")

_MAX_PACKET = 35000  # RFC 4253 section 6.1: every implementation handles packets this large
_MAX_PREAMBLE_LINES = 32  # text lines a server may send before its version line
_MAX_LINE = 1024
_MAX_NAMES = 64  # per list; real servers send a dozen or two
# RFC 4251 section 6: an algorithm name is printable US-ASCII, at most 64 characters, and
# a name-list separates names with commas. Anything else is dropped as malformed.
_NAME = re.compile(r"[A-Za-z0-9@._+-]{1,64}")

# Insecure: no protection at all, practical attacks, or a strength below 80 bits.
_INSECURE_KEX = {"diffie-hellman-group1-sha1", "rsa1024-sha1"}  # 1024-bit; RFC 9142
_INSECURE_KEX_PREFIXES = ("gss-group1-sha1-",)
_INSECURE_HOST_KEYS = {"ssh-dss"}  # DSA keys are limited to 1024 bits
_INSECURE_CIPHERS = {
    "none",  # no encryption
    "arcfour",  # RC4, prohibited by RFC 8758
    "arcfour128",
    "arcfour256",
    "des-cbc",  # single DES, 56-bit key
    "des-cbc@ssh.com",
}
_INSECURE_MACS = {
    "none",  # no integrity protection
    "hmac-md5",
    "hmac-md5-96",
    "hmac-md5-etm@openssh.com",
    "hmac-md5-96-etm@openssh.com",
}

# Weak: deprecated, though not broken in practice.
_WEAK_KEX = {"diffie-hellman-group-exchange-sha1", "ecmqv-sha2"}  # RFC 9142: SHOULD NOT
_WEAK_KEX_PREFIXES = ("gss-gex-sha1-",)
_WEAK_HOST_KEYS = {"ssh-rsa"}  # RSA signatures over SHA-1; off by default since OpenSSH 8.8
_WEAK_MACS = {"hmac-sha1-96", "hmac-sha1-96-etm@openssh.com"}  # truncated SHA-1
# Every CBC-mode cipher is weak (CVE-2008-5161, plaintext recovery); see classify().


@dataclass(frozen=True, slots=True)
class KexInit:
    """The algorithm lists of a KEXINIT payload, most preferred first."""

    kex: tuple[str, ...]
    host_keys: tuple[str, ...]
    ciphers: tuple[str, ...]  # client-to-server and server-to-client, merged
    macs: tuple[str, ...]  # client-to-server and server-to-client, merged
    compression: tuple[str, ...]


def parse_kexinit(payload: bytes) -> KexInit | None:
    """Read the name-lists of a KEXINIT payload, or ``None`` when it is not one."""
    if len(payload) < 17 or payload[0] != SSH_MSG_KEXINIT:
        return None
    lists: list[tuple[str, ...]] = []
    at = 17  # skip the message type (1 byte) and the random cookie (16 bytes)
    for _ in range(10):  # ten name-lists, each a 4-byte length and the names
        if len(payload) < at + 4:
            return None
        length = int.from_bytes(payload[at : at + 4], "big")
        if len(payload) < at + 4 + length:
            return None
        lists.append(_names(payload[at + 4 : at + 4 + length]))
        at += 4 + length
    kex, host_keys, ciphers_out, ciphers_in, macs_out, macs_in, zip_out, zip_in = lists[:8]
    return KexInit(
        kex=kex,
        host_keys=host_keys,
        ciphers=_merge(ciphers_out, ciphers_in),
        macs=_merge(macs_out, macs_in),
        compression=_merge(zip_out, zip_in),
    )


def classify(kexinit: KexInit) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The insecure and the weak algorithms of a KEXINIT, each labelled with its kind."""
    insecure: list[str] = []
    weak: list[str] = []
    for name in kexinit.kex:
        if name in _INSECURE_KEX or name.startswith(_INSECURE_KEX_PREFIXES):
            insecure.append(f"{name} (kex)")
        elif name in _WEAK_KEX or name.startswith(_WEAK_KEX_PREFIXES):
            weak.append(f"{name} (kex)")
    for name in kexinit.host_keys:
        if name in _INSECURE_HOST_KEYS:
            insecure.append(f"{name} (host key)")
        elif name in _WEAK_HOST_KEYS:
            weak.append(f"{name} (host key)")
    for name in kexinit.ciphers:
        if name in _INSECURE_CIPHERS:
            insecure.append(f"{name} (cipher)")
        elif "-cbc" in name:  # aes128-cbc, 3des-cbc, rijndael-cbc@lysator.liu.se, ...
            weak.append(f"{name} (cipher)")
    for name in kexinit.macs:
        if name in _INSECURE_MACS:
            insecure.append(f"{name} (MAC)")
        elif name in _WEAK_MACS:
            weak.append(f"{name} (MAC)")
    return tuple(insecure), tuple(weak)


def ssh_algorithms(target: Target, port: int, timeout: float) -> SSHInfo | None:
    """What the SSH server on *port* offers, with the insecure and weak algorithms picked out.

    ``None`` when the service does not answer like an SSH 2 server.
    """
    kexinit = read_kexinit(target, port, timeout)
    if kexinit is None:
        return None
    insecure, weak = classify(kexinit)
    return SSHInfo(
        kex=kexinit.kex,
        host_keys=kexinit.host_keys,
        ciphers=kexinit.ciphers,
        macs=kexinit.macs,
        insecure=insecure,
        weak=weak,
    )


def read_kexinit(target: Target, port: int, timeout: float) -> KexInit | None:
    """Exchange version lines with the server and read its KEXINIT."""
    try:
        with socket.create_connection((target.address, port), timeout=timeout) as sock:
            reader = _Reader(sock, timeout)
            version = reader.version_line()
            # "SSH-1.99" announces both protocol versions; plain "SSH-1.x" has no KEXINIT.
            if version is None or not version.startswith((b"SSH-2.0-", b"SSH-1.99-")):
                return None
            sock.sendall(CLIENT_VERSION)
            payload = reader.packet()
    except OSError:  # refused, reset, unreachable or timed out
        return None
    return parse_kexinit(payload) if payload is not None else None


class _Reader:
    """Reads a socket into a buffer, with one deadline for the whole exchange."""

    def __init__(self, sock: socket.socket, timeout: float) -> None:
        self._sock = sock
        self._deadline = time.monotonic() + timeout
        self._buffer = bytearray()

    def version_line(self) -> bytes | None:
        """The server's ``SSH-`` line; a server may send other text lines first (RFC 4253)."""
        for _ in range(_MAX_PREAMBLE_LINES):
            end = self._buffer.find(b"\n")
            while end < 0:
                if len(self._buffer) > _MAX_LINE or not self._fill():
                    return None
                end = self._buffer.find(b"\n")
            line = bytes(self._buffer[:end]).rstrip(b"\r")
            del self._buffer[: end + 1]
            if line.startswith(b"SSH-"):
                return line
        return None

    def packet(self) -> bytes | None:
        """The payload of the next binary packet, which is not encrypted yet (RFC 4253 6)."""
        while len(self._buffer) < 5:  # packet length (4 bytes) and padding length (1 byte)
            if not self._fill():
                return None
        length = int.from_bytes(self._buffer[:4], "big")
        padding = self._buffer[4]
        if not 2 <= length <= _MAX_PACKET or padding > length - 2:
            return None  # not an SSH packet, or not one worth reading
        while len(self._buffer) < 4 + length:
            if not self._fill():
                return None
        return bytes(self._buffer[5 : 4 + length - padding])

    def _fill(self) -> bool:
        """Read one more chunk; ``False`` when the peer is done or the time is up."""
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            return False
        self._sock.settimeout(remaining)
        try:
            chunk = self._sock.recv(4096)
        except OSError:  # timeout or reset
            return False
        self._buffer += chunk
        return bool(chunk)


def _names(field: bytes) -> tuple[str, ...]:
    """The names of a name-list; malformed names are dropped and long lists cut short."""
    names = field.decode("ascii", errors="replace").split(",")
    return tuple(name for name in names if _NAME.fullmatch(name))[:_MAX_NAMES]


def _merge(first: Iterable[str], second: Iterable[str]) -> tuple[str, ...]:
    """Both lists in order, without repeats: the two directions usually list the same."""
    return tuple(dict.fromkeys([*first, *second]))
