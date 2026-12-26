"""Shared fixtures: mock services on ephemeral loopback ports and sample reports."""

from __future__ import annotations

import dataclasses
import socket
import ssl
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest

from siberrecon.audit import audit
from siberrecon.lab import DEFAULT_SERVICES, Lab
from siberrecon.models import (
    HostResult,
    HTTPInfo,
    PortResult,
    PortState,
    ScanReport,
    Target,
    TLSInfo,
)
from siberrecon.ports import SERVICES, Service


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    """Every mock service from the lab, each on an ephemeral port picked by the OS."""
    with Lab(dataclasses.replace(service, port=0) for service in DEFAULT_SERVICES) as running:
        yield running


@pytest.fixture
def permissive_ssl(monkeypatch: pytest.MonkeyPatch) -> None:
    """New SSL contexts start without a protocol floor, as on some Python builds.

    Fedora's Python, for one, leaves the floor to the system's OpenSSL policy and sets
    none of its own.
    """
    # Wrap __new__ rather than replace the class: ssl.py refers to SSLContext by name.
    real_new = ssl.SSLContext.__new__

    def new_without_floor(
        cls: type[ssl.SSLContext], protocol: int, *args: object, **kwargs: object
    ) -> ssl.SSLContext:
        context = real_new(cls, protocol, *args, **kwargs)
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        return context

    monkeypatch.setattr(ssl.SSLContext, "__new__", staticmethod(new_without_floor))


@pytest.fixture
def free_port() -> int:
    """A loopback port with nothing listening on it."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def catalogue(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Temporarily add a catalogue entry, e.g. to treat an ephemeral port as Redis."""

    def register(port: int, name: str, *, tls: bool = False, http: bool = False) -> None:
        monkeypatch.setitem(SERVICES, port, Service(port, name, "test", tls=tls, http=http))

    return register


@pytest.fixture
def sample_report() -> ScanReport:
    """A report with hostile banners, TLS details and an unresponsive host."""
    web = Target("web.internal", "10.0.0.5")
    silent = Target("10.0.0.6", "10.0.0.6")
    now = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    hosts = [
        HostResult(
            web,
            [
                PortResult(22, PortState.OPEN, "syn-ack", "ssh", "SSH-2.0-OpenSSH_9.6", 0.42),
                PortResult(23, PortState.OPEN, "syn-ack", "telnet", '=HYPERLINK("http://x")'),
                PortResult(
                    80,
                    PortState.OPEN,
                    "syn-ack",
                    "http",
                    "200 OK · <script>alert(1)</script>",
                    1.5,
                    HTTPInfo(200, "OK", server="<script>alert(1)</script>"),
                ),
                PortResult(
                    443,
                    PortState.OPEN,
                    "syn-ack",
                    "https",
                    "200 OK | pipe",
                    2.0,
                    HTTPInfo(200, "OK"),
                    TLSInfo("TLSv1.3", "TLS_AES_256_GCM_SHA384", False, "self-signed certificate"),
                ),
                PortResult(3306, PortState.CLOSED, "conn-refused", "mysql"),
                PortResult(6379, PortState.FILTERED, "no-response", "redis"),
            ],
        ),
        HostResult(silent, [PortResult(22, PortState.FILTERED, "no-response", "ssh")]),
    ]
    return ScanReport(
        hosts=hosts,
        findings=audit(hosts, now=now),
        started_at=now,
        finished_at=now + timedelta(seconds=1.5),
        port_count=6,
        options={"targets": "web.internal, 10.0.0.6", "ports": "22,23,80,443,3306,6379"},
        scanner_host={"hostname": "scanner", "local_ip": "10.0.0.2"},
    )
