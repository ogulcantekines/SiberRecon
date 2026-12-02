"""Port specifications, presets and the built-in service catalogue."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass
from functools import cache

MIN_PORT = 1
MAX_PORT = 65535


class PortSpecError(ValueError):
    """Raised when a port specification cannot be parsed."""


@dataclass(frozen=True, slots=True)
class Service:
    """A well-known TCP service from the built-in catalogue."""

    port: int
    name: str
    category: str
    tls: bool = False  # implicit TLS: the handshake starts with the first byte
    http: bool = False  # HTTP-based protocol: the client has to speak first


CATALOGUE: tuple[Service, ...] = (
    # remote access
    Service(22, "ssh", "remote"),
    Service(23, "telnet", "remote"),
    Service(512, "rexec", "remote"),
    Service(513, "rlogin", "remote"),
    Service(514, "rsh", "remote"),
    Service(3389, "rdp", "remote"),
    Service(5900, "vnc", "remote"),
    Service(5985, "winrm", "remote", http=True),
    Service(5986, "winrm-https", "remote", tls=True, http=True),
    Service(6000, "x11", "remote"),
    # web
    Service(80, "http", "web", http=True),
    Service(443, "https", "web", tls=True, http=True),
    Service(3000, "http-dev", "web", http=True),
    Service(3128, "http-proxy", "web", http=True),
    Service(5000, "http-dev", "web", http=True),
    Service(8000, "http-alt", "web", http=True),
    Service(8008, "http-alt", "web", http=True),
    Service(8080, "http-alt", "web", http=True),
    Service(8081, "http-alt", "web", http=True),
    Service(8443, "https-alt", "web", tls=True, http=True),
    Service(8888, "http-alt", "web", http=True),
    Service(9090, "http-admin", "web", http=True),
    Service(9443, "https-alt", "web", tls=True, http=True),
    # mail
    Service(25, "smtp", "mail"),
    Service(110, "pop3", "mail"),
    Service(143, "imap", "mail"),
    Service(465, "smtps", "mail", tls=True),
    Service(587, "submission", "mail"),
    Service(993, "imaps", "mail", tls=True),
    Service(995, "pop3s", "mail", tls=True),
    # file sharing
    Service(21, "ftp", "file"),
    Service(139, "netbios-ssn", "file"),
    Service(445, "smb", "file"),
    Service(548, "afp", "file"),
    Service(873, "rsync", "file"),
    Service(2049, "nfs", "file"),
    # directory services and infrastructure
    Service(53, "dns", "infra"),
    Service(88, "kerberos", "infra"),
    Service(111, "rpcbind", "infra"),
    Service(135, "msrpc", "infra"),
    Service(389, "ldap", "infra"),
    Service(631, "ipp", "infra", http=True),
    Service(636, "ldaps", "infra", tls=True),
    Service(1723, "pptp", "infra"),
    Service(9100, "jetdirect", "infra"),
    # databases and caches
    Service(1433, "mssql", "db"),
    Service(1521, "oracle", "db"),
    Service(3306, "mysql", "db"),
    Service(5432, "postgresql", "db"),
    Service(5984, "couchdb", "db", http=True),
    Service(6379, "redis", "db"),
    Service(8086, "influxdb", "db", http=True),
    Service(9042, "cassandra", "db"),
    Service(9200, "elasticsearch", "db", http=True),
    Service(11211, "memcached", "db"),
    Service(27017, "mongodb", "db"),
    # devops and orchestration
    Service(2375, "docker", "devops", http=True),
    Service(2376, "docker-tls", "devops", tls=True, http=True),
    Service(2379, "etcd", "devops", http=True),
    Service(5601, "kibana", "devops", http=True),
    Service(6443, "kubernetes-api", "devops", tls=True, http=True),
    Service(8500, "consul", "devops", http=True),
    Service(10250, "kubelet", "devops", tls=True, http=True),
    # messaging
    Service(1883, "mqtt", "messaging"),
    Service(5672, "amqp", "messaging"),
    Service(8883, "mqtt-tls", "messaging", tls=True),
    Service(9092, "kafka", "messaging"),
    Service(15672, "rabbitmq-mgmt", "messaging", http=True),
)

SERVICES: dict[int, Service] = {service.port: service for service in CATALOGUE}

#: Named port sets usable in a port spec: the whole catalogue plus one per category.
PRESETS: dict[str, frozenset[int]] = {
    "common": frozenset(SERVICES),
    **{
        category: frozenset(s.port for s in CATALOGUE if s.category == category)
        for category in sorted({s.category for s in CATALOGUE})
    },
}

# A plaintext protocol name and its implicit-TLS counterpart.
_TLS_VARIANTS = {"http": "https", "imap": "imaps", "pop3": "pop3s", "smtp": "smtps", "ftp": "ftps"}
_SERVICES_DB_LOCK = threading.Lock()


def parse_ports(spec: str) -> list[int]:
    """Expand a port specification into a sorted list of unique ports.

    Comma-separated entries may be single ports (``22``), ranges
    (``8000-8100``), open-ended ranges (``-1024`` is 1-1024, ``60000-`` runs
    to 65535), ``-`` or ``all`` for every port, or a preset name such as
    ``common``, ``web`` or ``db``.
    """
    ports: set[int] = set()
    for raw in spec.split(","):
        entry = raw.strip().lower()
        if not entry:
            raise PortSpecError(f"empty entry in port list {spec!r}")
        if entry in PRESETS:
            ports |= PRESETS[entry]
        elif entry == "all":
            ports.update(range(MIN_PORT, MAX_PORT + 1))
        elif "-" in entry:
            start_text, _, end_text = entry.partition("-")
            start = _to_port(start_text, entry) if start_text else MIN_PORT
            end = _to_port(end_text, entry) if end_text else MAX_PORT
            if start > end:
                raise PortSpecError(f"invalid range {entry!r}: start is greater than end")
            ports.update(range(start, end + 1))
        else:
            ports.add(_to_port(entry, entry))
    return sorted(ports)


def lookup(port: int) -> Service | None:
    """Return the catalogue entry for *port*, if there is one."""
    return SERVICES.get(port)


def service_name(port: int) -> str:
    """Best-effort service name: the catalogue first, then the OS services database."""
    known = SERVICES.get(port)
    return known.name if known else _os_service_name(port)


def resolve_service(port: int, detected: str | None, *, tls: bool = False) -> str:
    """Choose the most informative name for an open port.

    A protocol recognised from the service's response beats the port's usual
    assignment (SSH on 2222 is still SSH), with one exception: a generic
    "http" answer on a port whose catalogue entry is HTTP-based keeps the more
    specific name, so 2375 stays "docker" and 9200 stays "elasticsearch".
    """
    known = lookup(port)
    if detected is None:
        return known.name if known else service_name(port)
    if detected == "http" and known is not None and known.http:
        return known.name
    return _TLS_VARIANTS.get(detected, detected) if tls else detected


def _to_port(text: str, entry: str) -> int:
    if not (text.isascii() and text.isdigit()):
        presets = ", ".join(PRESETS)
        raise PortSpecError(
            f"invalid port entry {entry!r} (use numbers, ranges like 20-25, or presets: {presets})"
        )
    port = int(text)
    if not MIN_PORT <= port <= MAX_PORT:
        raise PortSpecError(f"port {port} is out of range ({MIN_PORT}-{MAX_PORT})")
    return port


@cache
def _os_service_name(port: int) -> str:
    # getservbyport() returns a pointer into static storage inside libc, so calls
    # from concurrent scanner threads could clobber each other: serialise them.
    with _SERVICES_DB_LOCK:
        try:
            return socket.getservbyport(port, "tcp")
        except OSError:
            return "unknown"
