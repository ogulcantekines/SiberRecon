"""Data model shared by the scanner, the audit engine and the reporters.

Everything here is a plain dataclass without I/O, so results are easy to
test, compare and serialise.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class PortState(StrEnum):
    """Outcome of a TCP connect probe."""

    OPEN = "open"  # handshake completed: a service is listening
    CLOSED = "closed"  # host replied with RST: reachable, but nothing listens there
    FILTERED = "filtered"  # no reply or an ICMP error: something drops the packets


class Severity(StrEnum):
    """Risk level of a finding, declared from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Numeric rank for sorting and thresholds; higher means more severe."""
        members = list(Severity)
        return len(members) - members.index(self)


@dataclass(frozen=True, slots=True)
class Target:
    """A single host to scan."""

    host: str  # what the user asked for: a hostname or an IP literal
    address: str  # the resolved IP address that is actually probed

    @property
    def is_hostname(self) -> bool:
        return self.host != self.address

    @property
    def label(self) -> str:
        """``example.com (93.184.215.14)`` for hostnames, the bare IP otherwise."""
        return f"{self.host} ({self.address})" if self.is_hostname else self.address

    @property
    def is_loopback(self) -> bool:
        return ipaddress.ip_address(self.address).is_loopback

    @property
    def sort_key(self) -> tuple[int, int]:
        """Numeric ordering: 10.0.0.9 before 10.0.0.10, IPv4 before IPv6."""
        ip = ipaddress.ip_address(self.address)
        return ip.version, int(ip)


@dataclass(frozen=True, slots=True)
class HTTPInfo:
    """Facts parsed from an HTTP response."""

    status: int
    reason: str = ""
    server: str | None = None
    powered_by: str | None = None
    location: str | None = None
    content_type: str | None = None  # media type without parameters, e.g. "text/html"
    # Security headers. hsts_max_age is None without a Strict-Transport-Security header and
    # 0 when the header has no valid max-age.
    hsts_max_age: int | None = None
    csp: bool = False  # Content-Security-Policy is set
    frame_protection: bool = False  # X-Frame-Options or a CSP frame-ancestors directive
    nosniff: bool = False  # X-Content-Type-Options: nosniff

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml")

    @property
    def summary(self) -> str:
        """``301 Moved Permanently · nginx/1.24.0``"""
        status = f"{self.status} {self.reason}".strip()
        return f"{status} · {self.server}" if self.server else status


@dataclass(frozen=True, slots=True)
class TLSInfo:
    """Facts learned from a TLS handshake."""

    version: str | None = None  # negotiated protocol, e.g. "TLSv1.3"
    cipher: str | None = None
    trusted: bool = False  # chain verified against the system trust store
    verify_error: str | None = None  # OpenSSL's reason when verification failed
    subject: str | None = None  # leaf certificate common name (only when trusted)
    issuer: str | None = None
    not_after: datetime | None = None  # expiry date (only when trusted)
    legacy_protocols: tuple[str, ...] = ()  # SSLv3, TLSv1.0 or TLSv1.1 still accepted
    insecure_ciphers: tuple[str, ...] = ()  # NULL, anonymous, export or DES suites accepted
    weak_ciphers: tuple[str, ...] = ()  # RC4 or 3DES suites accepted

    def days_left(self, now: datetime | None = None) -> int | None:
        if self.not_after is None:
            return None
        return (self.not_after - (now or datetime.now(UTC))).days

    @property
    def summary(self) -> str:
        """``TLSv1.2 · CN=example.com · legacy TLSv1.0 · 1 weak cipher suite``"""
        parts = [self.version or "TLS"]
        if self.trusted:
            if self.subject:
                parts.append(f"CN={self.subject}")
            if self.not_after:
                parts.append(f"expires {self.not_after:%Y-%m-%d}")
        elif self.verify_error:
            parts.append(f"untrusted ({self.verify_error})")
        else:
            parts.append("certificate not verified")
        if self.legacy_protocols:
            parts.append(f"legacy {', '.join(self.legacy_protocols)}")
        if self.insecure_ciphers:
            parts.append(_count(len(self.insecure_ciphers), "insecure cipher suite"))
        if self.weak_ciphers:
            parts.append(_count(len(self.weak_ciphers), "weak cipher suite"))
        return " · ".join(parts)


@dataclass(frozen=True, slots=True)
class SSHInfo:
    """What an SSH server offers before authentication, read from its KEXINIT message.

    Every list is in the server's order of preference. ``insecure`` and ``weak`` name
    the offered algorithms that are broken or deprecated, each with its kind, e.g.
    ``"hmac-md5 (MAC)"``.
    """

    kex: tuple[str, ...] = ()  # key exchange algorithms
    host_keys: tuple[str, ...] = ()  # host key (signature) algorithms
    ciphers: tuple[str, ...] = ()
    macs: tuple[str, ...] = ()
    insecure: tuple[str, ...] = ()
    weak: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        """``1 insecure SSH algorithm · 3 weak SSH algorithms``, or empty when there are none."""
        parts = []
        if self.insecure:
            parts.append(_count(len(self.insecure), "insecure SSH algorithm"))
        if self.weak:
            parts.append(_count(len(self.weak), "weak SSH algorithm"))
        return " · ".join(parts)


@dataclass(frozen=True, slots=True)
class PortResult:
    """Everything learned about one TCP port on one host."""

    port: int
    state: PortState
    reason: str  # evidence for the state: syn-ack, conn-refused, no-response, host-unreach…
    service: str = "unknown"
    banner: str | None = None  # sanitised first line of the service's response
    latency_ms: float | None = None  # TCP connect time, open ports only
    http: HTTPInfo | None = None
    tls: TLSInfo | None = None
    ssh: SSHInfo | None = None

    @property
    def details(self) -> str:
        """One-line description for tables: banner plus TLS and SSH summaries."""
        parts = [self.banner] if self.banner else []
        if self.tls is not None:
            parts.append(self.tls.summary)
        if self.ssh is not None and self.ssh.summary:
            parts.append(self.ssh.summary)
        return " · ".join(parts)


@dataclass(slots=True)
class HostResult:
    """Scan results for one target."""

    target: Target
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [port for port in self.ports if port.state is PortState.OPEN]

    @property
    def is_up(self) -> bool:
        """A host is up if it answered at all, with a SYN-ACK or with a RST."""
        return any(port.state is not PortState.FILTERED for port in self.ports)

    def count(self, state: PortState) -> int:
        return sum(1 for port in self.ports if port.state is state)


@dataclass(frozen=True, slots=True)
class Finding:
    """A security observation produced by an audit check."""

    check_id: str
    severity: Severity
    title: str
    detail: str  # what was observed on this particular port
    recommendation: str
    target: Target
    port: int
    service: str


@dataclass(slots=True)
class ScanReport:
    """A complete run: what was scanned, what was found, and how."""

    hosts: list[HostResult]
    findings: list[Finding]
    started_at: datetime
    finished_at: datetime
    port_count: int  # ports probed per host
    options: dict[str, object] = field(default_factory=dict)
    scanner_host: dict[str, str] = field(default_factory=dict)

    @property
    def duration(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def hosts_up(self) -> list[HostResult]:
        return [host for host in self.hosts if host.is_up]

    @property
    def open_port_count(self) -> int:
        return sum(len(host.open_ports) for host in self.hosts)

    def severity_counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts


def _count(number: int, noun: str) -> str:
    """``1 weak cipher suite``, ``2 weak cipher suites``"""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"
