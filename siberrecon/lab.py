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
class MockService:
    """A fake network service: an optional greeting and an optional canned reply."""

    name: str
    port: int
    description: str
    greeting: bytes = b""  # sent as soon as a client connects
    reply: Responder | None = None  # answer to the client's first message
    tls: bool = False  # wrap the connection in TLS (self-signed certificate)
    # Legacy versions (0x0300 SSL 3.0, 0x0301 TLS 1.0, 0x0302 TLS 1.1) to pretend to accept.
    # The local OpenSSL cannot speak them, so their ServerHello is written by hand.
    legacy_tls: frozenset[int] = frozenset()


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


def client_hello_version(data: bytes) -> int | None:
    """The protocol version a TLS ClientHello offers, read from its first 11 bytes."""
    # Record header: type 22 (handshake), version, length. Handshake header: type 1
    # (ClientHello), length. Then the version the client offers.
    if len(data) < 11 or data[0] != 0x16 or data[1] != 3 or data[5] != 0x01:
        return None
    return int.from_bytes(data[9:11], "big")


def legacy_tls_reply(version: int, accepted: frozenset[int]) -> bytes:
    """Answer a ClientHello for a legacy *version* like a server that accepts *accepted*.

    An accepted version gets a ServerHello for that version (TLS_RSA_WITH_AES_128_CBC_SHA,
    no session id); any other version gets a fatal protocol_version alert. The handshake
    ends there, which is as far as a scanner reads.
    """
    if version not in accepted:
        return b"\x15\x03\x01\x00\x02\x02\x46"  # alert record: fatal (2), protocol_version (70)
    body = version.to_bytes(2, "big") + os.urandom(32) + b"\x00" + b"\x00\x2f" + b"\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body  # ServerHello
    return b"\x16" + version.to_bytes(2, "big") + len(message).to_bytes(2, "big") + message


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
    MockService("ssh", 2222, "OpenSSH 7.4", greeting=b"SSH-2.0-OpenSSH_7.4\r\n"),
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
        reply=http_responder("Docker/20.10.7 (linux)", "Api-Version: 1.41\r\n"),
    ),
    MockService("mysql", 3306, "MySQL 5.5 greeting", greeting=mysql_greeting("5.5.62-log")),
    MockService("redis", 6379, "Redis without a password", reply=redis_responder),
    MockService(
        "http",
        8080,
        "Apache + PHP leaking versions",
        reply=http_responder("Apache/2.4.29 (Ubuntu)", "X-Powered-By: PHP/5.6.40\r\n"),
    ),
    MockService(
        "https",
        8443,
        "nginx with a self-signed certificate",
        reply=http_responder("nginx/1.14.0"),
        tls=True,
    ),
    MockService(
        "legacy-tls",
        9443,
        "IIS still accepting TLS 1.0 and 1.1",
        reply=http_responder("Microsoft-IIS/8.5", "X-Powered-By: ASP.NET\r\n"),
        tls=True,
        legacy_tls=frozenset({0x0301, 0x0302}),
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
    allow_reuse_address = True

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
        if service.legacy_tls:
            version = _peek_client_hello_version(connection)
            if version is not None and version < 0x0303:  # older than TLS 1.2
                connection.sendall(legacy_tls_reply(version, service.legacy_tls))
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


def _peek_client_hello_version(connection: socket.socket) -> int | None:
    """Look at the start of a ClientHello without consuming it, so TLS can still read it."""
    try:
        return client_hello_version(connection.recv(11, socket.MSG_PEEK))
    except OSError:  # timeout or reset
        return None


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
