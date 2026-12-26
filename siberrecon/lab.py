"""A local practice lab: mock services that let you try SiberRecon safely.

Run ``siberrecon-lab`` (or ``python -m siberrecon.lab``) and scan 127.0.0.1 in
another terminal. The services only *pretend* to be vulnerable: each sends a
canned banner or response and nothing else. They always bind to the loopback
interface, so nothing is exposed to the network.

The test suite reuses the same mock services on ephemeral ports.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from rich import box
from rich.console import Console
from rich.table import Table

LOOPBACK = "127.0.0.1"

Responder = Callable[[bytes], bytes]


@dataclass(frozen=True, slots=True)
class OldTLS:
    """The handshake answers of a TLS stack from before TLS 1.3, written by hand.

    The local OpenSSL refuses old protocol versions and weak cipher suites, so it cannot
    play an old server. This class answers a ClientHello the way such a server would:
    the newest version both sides know, and the first of its own suites that the client
    offered. The handshake ends after that answer, which is as far as a scanner reads.
    """

    versions: frozenset[int]  # wire versions: 0x0300 SSL 3.0 ... 0x0303 TLS 1.2
    cipher_suites: tuple[int, ...]  # the suites it accepts, in its order of preference

    def answer(self, version: int, offered: Sequence[int]) -> bytes:
        """A ServerHello, or a fatal alert when nothing is shared."""
        shared = [known for known in self.versions if known <= version]
        if not shared:
            return _alert(70)  # protocol_version
        suite = next((suite for suite in self.cipher_suites if suite in offered), None)
        if suite is None:
            return _alert(40)  # handshake_failure
        chosen = max(shared)
        body = (
            chosen.to_bytes(2, "big")  # the version
            + os.urandom(32)  # the server random
            + b"\x00"  # session id: empty
            + suite.to_bytes(2, "big")  # the cipher suite
            + b"\x00"  # compression method: null
        )
        message = b"\x02" + len(body).to_bytes(3, "big") + body  # ServerHello
        return b"\x16" + chosen.to_bytes(2, "big") + len(message).to_bytes(2, "big") + message


@dataclass(frozen=True, slots=True)
class MockService:
    """A fake network service: an optional greeting and an optional canned reply."""

    name: str
    port: int
    description: str
    greeting: bytes = b""  # sent as soon as a client connects
    reply: Responder | None = None  # answer to the client's first message
    tls: bool = False  # wrap the connection in TLS (self-signed certificate)
    # Answers clients that do not offer TLS 1.3 (old clients and scanners) by hand, like
    # an old server would. Clients that offer TLS 1.3 get the real TLS above.
    old_tls: OldTLS | None = None


def http_responder(server: str, extra_headers: str = "") -> Responder:
    """Answer any request with an empty ``200 OK`` carrying the given headers."""

    def respond(_request: bytes) -> bytes:
        return (
            f"HTTP/1.1 200 OK\r\nServer: {server}\r\n{extra_headers}"
            "Content-Length: 0\r\nConnection: close\r\n\r\n"
        ).encode()

    return respond


def redis_responder(request: bytes) -> bytes:
    """Behave like a Redis server without a password: PING is answered with PONG."""
    return b"+PONG\r\n" if request.strip().upper() == b"PING" else b"-ERR unknown command\r\n"


def ssh_kexinit(
    kex: Sequence[str], host_keys: Sequence[str], ciphers: Sequence[str], macs: Sequence[str]
) -> bytes:
    """An SSH_MSG_KEXINIT packet offering these algorithms, as a server sends it unencrypted."""
    lists = (kex, host_keys, ciphers, ciphers, macs, macs, ("none",), ("none",), (), ())
    payload = (
        b"\x14"  # SSH_MSG_KEXINIT
        + os.urandom(16)  # cookie
        + b"".join(_name_list(names) for names in lists)
        + b"\x00"  # first_kex_packet_follows: false
        + bytes(4)  # reserved
    )
    # Packet length, padding length, payload and padding add up to a multiple of 8, with
    # at least 4 bytes of padding (RFC 4253 section 6).
    padding = 8 - (5 + len(payload)) % 8
    if padding < 4:
        padding += 8
    body = bytes([padding]) + payload + os.urandom(padding)
    return len(body).to_bytes(4, "big") + body


def ssh_responder(
    kex: Sequence[str], host_keys: Sequence[str], ciphers: Sequence[str], macs: Sequence[str]
) -> Responder:
    """Answer a client's version line with a KEXINIT, like an SSH server does."""

    def respond(request: bytes) -> bytes:
        if not request.startswith(b"SSH-"):
            return b"Protocol mismatch.\r\n"
        return ssh_kexinit(kex, host_keys, ciphers, macs)

    return respond


def parse_client_hello(data: bytes) -> tuple[int, tuple[int, ...]] | None:
    """The version and cipher suites a TLS ClientHello offers, or ``None`` for other data."""
    # Record header (5): type 22 (handshake), version, length. Handshake header (4): type 1
    # (ClientHello), length. Then the version (2), the client random (32) and the session id.
    if len(data) < 44 or data[0] != 0x16 or data[1] != 3 or data[5] != 0x01:
        return None
    suites_at = 44 + data[43]  # skip the session id
    if len(data) < suites_at + 2:
        return None
    suites_end = suites_at + 2 + int.from_bytes(data[suites_at : suites_at + 2], "big")
    if len(data) < suites_end:
        return None
    suites = range(suites_at + 2, suites_end, 2)
    return int.from_bytes(data[9:11], "big"), tuple(
        int.from_bytes(data[at : at + 2], "big") for at in suites
    )


def _name_list(names: Sequence[str]) -> bytes:
    """An SSH name-list: a 4-byte length and the comma-separated names."""
    text = ",".join(names).encode("ascii")
    return len(text).to_bytes(4, "big") + text


def _alert(description: int) -> bytes:
    """A fatal TLS alert record, e.g. 70 (protocol_version) or 40 (handshake_failure)."""
    return b"\x15\x03\x01\x00\x02\x02" + bytes([description])


def mysql_greeting(version: str) -> bytes:
    """Build a MySQL protocol v10 handshake packet announcing *version*."""
    payload = (
        b"\x0a"  # protocol version 10
        + version.encode()
        + b"\x00"
        + (42).to_bytes(4, "little")  # connection id
        + b"abcdefgh\x00"  # first part of the auth salt
        + b"\xff\xf7\x21\x02\x00\xff\x81\x15"  # capabilities, charset, status flags
        + b"\x00" * 10
        + b"ijklmnopqrst\x00mysql_native_password\x00"
    )
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


DEFAULT_SERVICES: tuple[MockService, ...] = (
    MockService("ftp", 2121, "vsFTPd 2.3.4, cleartext FTP", greeting=b"220 (vsFTPd 2.3.4)\r\n"),
    MockService(
        "ssh",
        2222,
        "OpenSSH 7.4 with legacy algorithms enabled",
        greeting=b"SSH-2.0-OpenSSH_7.4\r\n",
        reply=ssh_responder(
            kex=(
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group1-sha1",  # re-enabled for an old client
            ),
            host_keys=("ssh-rsa", "rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"),
            ciphers=(
                "chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes128-cbc",
                "3des-cbc",
            ),
            macs=(
                "umac-128-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha1",
                "hmac-md5",
            ),
        ),
    ),
    MockService(
        "telnet",
        2323,
        "Telnet option negotiation",
        greeting=b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27",
    ),
    MockService(
        "docker",
        2375,
        "Docker Engine API without TLS",
        reply=http_responder(
            "Docker/20.10.7 (linux)", "Api-Version: 1.41\r\nContent-Type: application/json\r\n"
        ),
    ),
    MockService("mysql", 3306, "MySQL 5.5 greeting", greeting=mysql_greeting("5.5.62-log")),
    MockService("redis", 6379, "Redis without a password", reply=redis_responder),
    MockService(
        "http",
        8080,
        "Apache + PHP leaking versions",
        reply=http_responder(
            "Apache/2.4.29 (Ubuntu)",
            "X-Powered-By: PHP/5.6.40\r\nContent-Type: text/html; charset=UTF-8\r\n",
        ),
    ),
    MockService(
        "https",
        8443,
        "nginx with a self-signed certificate",
        # Hardened headers, except for a Content-Security-Policy.
        reply=http_responder(
            "nginx/1.14.0",
            "Content-Type: text/html\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "X-Frame-Options: SAMEORIGIN\r\n"
            "X-Content-Type-Options: nosniff\r\n",
        ),
        tls=True,
    ),
    MockService(
        "legacy-tls",
        9443,
        "IIS still accepting TLS 1.0, TLS 1.1 and 3DES",
        reply=http_responder(
            "Microsoft-IIS/8.5", "X-Powered-By: ASP.NET\r\nContent-Type: text/html\r\n"
        ),
        tls=True,
        old_tls=OldTLS(
            versions=frozenset({0x0301, 0x0302, 0x0303}),
            # ECDHE and plain RSA with AES first, TLS_RSA_WITH_3DES_EDE_CBC_SHA last
            cipher_suites=(0xC014, 0xC013, 0x0035, 0x002F, 0x000A),
        ),
    ),
)


class Lab:
    """Run mock services in background threads; use as a context manager."""

    def __init__(self, services: Iterable[MockService] | None = None) -> None:
        self.services = list(DEFAULT_SERVICES if services is None else services)
        self.running: dict[str, int] = {}  # service name -> bound port
        self.skipped: dict[str, str] = {}  # service name -> reason it did not start
        self.certificate: Path | None = None  # self-signed certificate used by TLS services
        self._servers: list[_MockServer] = []
        self._workdir: tempfile.TemporaryDirectory[str] | None = None

    def start(self) -> Self:
        tls_context = self._tls_context() if any(s.tls for s in self.services) else None
        for service in self.services:
            if service.tls and tls_context is None:
                self.skipped[service.name] = "needs the openssl CLI to create a certificate"
                continue
            try:
                server = _MockServer(service, tls_context if service.tls else None)
            except OSError as exc:
                self.skipped[service.name] = f"port {service.port} unavailable: {exc.strerror}"
                continue
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._servers.append(server)
            self.running[service.name] = server.server_address[1]
        return self

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._servers.clear()
        if self._workdir is not None:
            self._workdir.cleanup()
            self._workdir = None

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

    def _tls_context(self) -> ssl.SSLContext | None:
        self._workdir = tempfile.TemporaryDirectory(prefix="siberrecon-lab-")
        paths = create_self_signed_certificate(Path(self._workdir.name))
        if paths is None:
            return None
        self.certificate = paths[0]
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # An explicit floor, as in fingerprint: old versions come only from OldTLS, so a
        # real TLS service answers the same whichever Python runs the lab.
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(*paths)
        return context


def create_self_signed_certificate(directory: Path) -> tuple[Path, Path] | None:
    """Create a throwaway self-signed certificate and key with the openssl CLI."""
    openssl = shutil.which("openssl")
    if openssl is None:
        return None
    cert, key = directory / "lab-cert.pem", directory / "lab-key.pem"
    command = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
        "-subj", "/CN=siberrecon.lab", "-keyout", str(key), "-out", str(cert),
    ]  # fmt: skip
    # Fixed argument list from a resolved executable, no shell involved.
    result = subprocess.run(command, capture_output=True, check=False)  # noqa: S603
    return (cert, key) if result.returncode == 0 else None


class _MockServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # SO_REUSEADDR lets a restarted lab rebind ports still in TIME_WAIT on Linux and macOS.
    # On Windows it would let the lab bind a port another program is listening on, so a
    # busy port would be shared instead of skipped; socket.create_server leaves it off there.
    allow_reuse_address = os.name != "nt"

    def __init__(self, service: MockService, tls_context: ssl.SSLContext | None) -> None:
        self.service = service
        self.tls_context = tls_context
        super().__init__((LOOPBACK, service.port), _MockHandler)

    def handle_error(self, request: object, client_address: object) -> None:
        """Scanners hang up abruptly all the time; that is not worth a traceback."""


class _MockHandler(socketserver.BaseRequestHandler):
    server: _MockServer
    request: socket.socket

    def handle(self) -> None:
        service = self.server.service
        connection = self.request
        connection.settimeout(5)
        if service.old_tls is not None:
            hello = _peek_client_hello(connection)
            if hello is not None and not _offers_tls13(hello[1]):
                connection.sendall(service.old_tls.answer(*hello))
                return
        if self.server.tls_context is not None:
            connection = self.server.tls_context.wrap_socket(connection, server_side=True)
        with connection:
            if service.greeting:
                connection.sendall(service.greeting)
            if service.reply is not None:
                request = connection.recv(4096)
                if request:
                    connection.sendall(service.reply(request))


def _peek_client_hello(connection: socket.socket) -> tuple[int, tuple[int, ...]] | None:
    """Look at a ClientHello without consuming it, so real TLS can still read it."""
    try:
        return parse_client_hello(connection.recv(1024, socket.MSG_PEEK))
    except OSError:  # timeout or reset
        return None


def _offers_tls13(cipher_suites: Iterable[int]) -> bool:
    """TLS 1.3 suites are 0x1301-0x1305: only a modern client offers them."""
    return any(0x1301 <= suite <= 0x1305 for suite in cipher_suites)


def main(argv: Sequence[str] | None = None) -> int:
    """Start the lab and keep it running until Ctrl+C."""
    argparse.ArgumentParser(
        prog="siberrecon-lab",
        description=f"Start mock services on {LOOPBACK} so you can try SiberRecon safely.",
    ).parse_args(argv)
    console = Console(highlight=False)
    with Lab() as lab:
        table = Table(
            title=f"SiberRecon lab · mock services on {LOOPBACK}",
            title_justify="left",
            title_style="bold",
            box=box.SIMPLE_HEAD,
            header_style="bold",
        )
        table.add_column("SERVICE", style="cyan")
        table.add_column("PORT", justify="right")
        table.add_column("PRETENDS TO BE")
        for service in lab.services:
            if service.name in lab.running:
                table.add_row(service.name, str(lab.running[service.name]), service.description)
        console.print(table)
        for name, reason in lab.skipped.items():
            console.print(f"[yellow]skipped {name}:[/] {reason}")
        if not lab.running:
            return 1
        ports = ",".join(str(port) for port in sorted(lab.running.values()))
        console.print(f"\nIn another terminal run:\n  [bold]siberrecon -t {LOOPBACK} -p {ports}[/]")
        console.print("\nPress Ctrl+C to stop the lab.", style="dim")
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            console.print("Stopping lab.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
