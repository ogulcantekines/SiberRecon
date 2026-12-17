"""SSH KEXINIT: packet parsing, algorithm classification and real exchanges."""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager

import pytest

from siberrecon.models import SSHInfo, Target
from siberrecon.sshprobe import (
    CLIENT_VERSION,
    KexInit,
    classify,
    parse_kexinit,
    read_kexinit,
    ssh_algorithms,
)

LOCALHOST = Target("127.0.0.1", "127.0.0.1")

# What OpenSSH 10.0 offers with its compiled-in defaults (measured on 2026-12-17).
OPENSSH_10 = KexInit(
    kex=(
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
    ),
    host_keys=("ssh-ed25519",),
    ciphers=(
        "chacha20-poly1305@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
    ),
    macs=(
        "umac-64-etm@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha1-etm@openssh.com",
        "umac-64@openssh.com",
        "umac-128@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-512",
        "hmac-sha1",
    ),
    compression=("none", "zlib@openssh.com"),
)


def name_list(names: Sequence[str] | str) -> bytes:
    text = names if isinstance(names, str) else ",".join(names)
    return len(text).to_bytes(4, "big") + text.encode()


def kexinit_payload(
    kex: Sequence[str] = ("curve25519-sha256",),
    host_keys: Sequence[str] = ("ssh-ed25519",),
    ciphers: Sequence[str] = ("aes128-ctr",),
    macs: Sequence[str] = ("hmac-sha2-256",),
    ciphers_in: Sequence[str] | None = None,
) -> bytes:
    lists = [kex, host_keys, ciphers, ciphers if ciphers_in is None else ciphers_in, macs, macs]
    lists += [("none",), ("none",), (), ()]  # compression both ways, languages both ways
    return b"\x14" + bytes(16) + b"".join(name_list(names) for names in lists) + bytes(5)


def packet(payload: bytes) -> bytes:
    padding = 8 - (5 + len(payload)) % 8
    padding += 8 if padding < 4 else 0
    body = bytes([padding]) + payload + bytes(padding)
    return len(body).to_bytes(4, "big") + body


@contextmanager
def ssh_server(handler: Callable[[socket.socket], None]) -> Iterator[int]:
    """One connection to a fake SSH server on a free loopback port, run by *handler*."""
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def serve() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                handler(connection)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield int(listener.getsockname()[1])
        thread.join(timeout=5)


def read_line(connection: socket.socket) -> bytes:
    line = b""
    while not line.endswith(b"\n"):
        chunk = connection.recv(1)
        if not chunk:
            break
        line += chunk
    return line


def test_parse_kexinit() -> None:
    payload = kexinit_payload(
        kex=("curve25519-sha256", "diffie-hellman-group14-sha256"),
        ciphers=("aes128-ctr", "aes256-gcm@openssh.com"),
        ciphers_in=("aes256-gcm@openssh.com", "3des-cbc"),  # directions may differ
    )
    kexinit = parse_kexinit(payload)
    assert kexinit == KexInit(
        kex=("curve25519-sha256", "diffie-hellman-group14-sha256"),
        host_keys=("ssh-ed25519",),
        ciphers=("aes128-ctr", "aes256-gcm@openssh.com", "3des-cbc"),  # merged, no repeats
        macs=("hmac-sha2-256",),
        compression=("none",),
    )


def test_malformed_names_are_dropped() -> None:
    # Names come from the server: only printable ASCII without spaces, 64 characters at most.
    kexinit = parse_kexinit(kexinit_payload(kex=f"curve25519-sha256,bad name,\x1b[31m,{'x' * 65}"))
    assert kexinit is not None
    assert kexinit.kex == ("curve25519-sha256",)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x15" + kexinit_payload()[1:],  # message 21 (NEWKEYS), not 20 (KEXINIT)
        kexinit_payload()[:40],  # cut inside the name-lists
        b"\x14" + bytes(16) + (1000).to_bytes(4, "big") + b"short",  # length beyond the data
    ],
)
def test_parse_kexinit_rejects_other_data(payload: bytes) -> None:
    assert parse_kexinit(payload) is None


def test_a_modern_server_offers_nothing_to_report() -> None:
    assert classify(OPENSSH_10) == ((), ())


def test_classification() -> None:
    kexinit = KexInit(
        kex=(
            "curve25519-sha256",
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",  # SHA-1, but RFC 9142 still allows it: not flagged
            "diffie-hellman-group-exchange-sha1",
            "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==",
            "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
        ),
        host_keys=("ssh-ed25519", "ssh-rsa", "ssh-dss"),
        ciphers=("aes128-ctr", "none", "arcfour", "des-cbc", "aes256-cbc", "3des-cbc"),
        macs=("hmac-sha2-256", "hmac-sha1", "none", "hmac-md5-96", "hmac-sha1-96"),
        compression=("none", "zlib@openssh.com"),  # "none" compression is normal
    )
    insecure, weak = classify(kexinit)
    assert insecure == (
        "diffie-hellman-group1-sha1 (kex)",
        "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g== (kex)",
        "ssh-dss (host key)",
        "none (cipher)",
        "arcfour (cipher)",
        "des-cbc (cipher)",  # single DES: insecure, not merely a weak CBC cipher
        "none (MAC)",
        "hmac-md5-96 (MAC)",
    )
    assert weak == (
        "diffie-hellman-group-exchange-sha1 (kex)",
        "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g== (kex)",
        "ssh-rsa (host key)",
        "aes256-cbc (cipher)",
        "3des-cbc (cipher)",
        "hmac-sha1-96 (MAC)",
    )


def test_summary() -> None:
    assert SSHInfo().summary == ""
    info = SSHInfo(insecure=("hmac-md5 (MAC)",), weak=("aes128-cbc (cipher)", "ssh-rsa (host key)"))
    assert info.summary == "1 insecure SSH algorithm · 2 weak SSH algorithms"


def test_reads_the_kexinit_after_exchanging_versions() -> None:
    received: list[bytes] = []
    payload = kexinit_payload(ciphers=("aes128-ctr", "aes128-cbc"), macs=("hmac-md5",))

    def openssh_like(connection: socket.socket) -> None:
        connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        received.append(read_line(connection))  # waits for the client's version first
        connection.sendall(packet(payload))

    with ssh_server(openssh_like) as port:
        info = ssh_algorithms(LOCALHOST, port, 2)
    assert received == [CLIENT_VERSION]
    assert CLIENT_VERSION.startswith(b"SSH-2.0-SiberRecon_")
    assert info == SSHInfo(
        kex=("curve25519-sha256",),
        host_keys=("ssh-ed25519",),
        ciphers=("aes128-ctr", "aes128-cbc"),
        macs=("hmac-md5",),
        insecure=("hmac-md5 (MAC)",),
        weak=("aes128-cbc (cipher)",),
    )


def test_text_lines_before_the_version_and_an_eager_kexinit() -> None:
    def chatty(connection: socket.socket) -> None:
        # Other text lines may come first (RFC 4253 4.2), and some servers send their
        # KEXINIT without waiting for the client's version.
        greeting = b"Authorized users only\r\nAll activity is logged\r\nSSH-2.0-dropbear\r\n"
        connection.sendall(greeting + packet(kexinit_payload()))
        read_line(connection)

    with ssh_server(chatty) as port:
        kexinit = read_kexinit(LOCALHOST, port, 2)
    assert kexinit is not None
    assert kexinit.kex == ("curve25519-sha256",)


@pytest.mark.parametrize(
    "answer",
    [
        b"SSH-1.5-OpenSSH_2.9\r\n",  # protocol 1 only: there is no KEXINIT
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"SSH-2.0-x\r\n\xff\xff\xff\xff\x05",  # a packet length no server would send
        b"SSH-2.0-x\r\n" + packet(kexinit_payload())[:30],  # half a packet, then close
        b"A" * 4000,  # no line end at all
        b"banner line\r\n" * 40 + b"SSH-2.0-x\r\n",  # too many lines before the version
        b"SSH-2.0-x\r\n",  # the version, then the connection ends
    ],
)
def test_anything_but_an_ssh2_server_gives_none(answer: bytes) -> None:
    def server(connection: socket.socket) -> None:
        connection.sendall(answer)

    with ssh_server(server) as port:
        assert read_kexinit(LOCALHOST, port, 1) is None


def test_a_server_that_goes_silent_gives_none() -> None:
    def silent(connection: socket.socket) -> None:
        connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        read_line(connection)
        connection.recv(1)  # never sends its KEXINIT; waits until the client gives up

    with ssh_server(silent) as port:
        assert read_kexinit(LOCALHOST, port, 0.3) is None


def test_closed_port_gives_none(free_port: int) -> None:
    assert ssh_algorithms(LOCALHOST, free_port, 0.5) is None
