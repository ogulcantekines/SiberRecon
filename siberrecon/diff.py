"""Compare two scans: ports that opened, closed or changed, and findings that are new or resolved.

Both sides are read from the JSON report format (see :func:`siberrecon.reporting.to_dict`),
so a scan that just finished and a report saved weeks ago go through the same code.

Only hosts and ports that *both* scans probed are compared. Scanning a narrower port
range today must not make yesterday's other open ports look closed. Hosts are matched
by the name they were scanned as, so a server that moves to a new IP address is still
compared with its own history.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from siberrecon.models import Finding, PortState, ScanReport, Severity, Target
from siberrecon.ports import parse_ports
from siberrecon.reporting import to_dict


class BaselineError(ValueError):
    """Raised when a file cannot be read as a SiberRecon JSON report."""


@dataclass(frozen=True, slots=True)
class OpenPort:
    """An open port as a report records it."""

    target: Target
    port: int
    service: str
    banner: str | None = None

    @property
    def summary(self) -> str:
        """``ssh · SSH-2.0-OpenSSH_9.6``, or only the service when there is no banner."""
        return f"{self.service} · {self.banner}" if self.banner else self.service


@dataclass(frozen=True, slots=True)
class Snapshot:
    """What one scan covered and found, in the shape a comparison needs."""

    started_at: datetime
    hosts: frozenset[str]  # every scanned target, by the name it was scanned as
    ports: frozenset[int]  # the ports probed on each host
    banners: bool  # False for a reachability-only scan (--no-banners)
    open_ports: Mapping[tuple[str, int], OpenPort]  # keyed by (host, port)
    findings: Mapping[tuple[str, int, str], Finding]  # keyed by (host, port, check id)

    @classmethod
    def from_report(cls, report: ScanReport) -> Snapshot:
        """Snapshot of a finished scan, read through the same JSON structure as a saved one."""
        return cls.from_json(to_dict(report))

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Snapshot:
        """Read a report in the JSON format.

        Raises KeyError, TypeError or ValueError when *data* is not a SiberRecon report.
        """
        if data["tool"]["name"] != "SiberRecon":
            raise ValueError("not a SiberRecon report")
        hosts: list[str] = []
        open_ports: dict[tuple[str, int], OpenPort] = {}
        for entry in data["hosts"]:
            target = _target(entry)
            hosts.append(target.host)
            for item in entry["ports"]:
                if item["state"] == PortState.OPEN:
                    port = OpenPort(target, int(item["port"]), str(item["service"]), item["banner"])
                    open_ports[target.host, port.port] = port
        findings: dict[tuple[str, int, str], Finding] = {}
        for item in data["findings"]:
            finding = Finding(
                check_id=str(item["id"]),
                severity=Severity(item["severity"]),
                title=str(item["title"]),
                detail=str(item["detail"]),
                recommendation=str(item["recommendation"]),
                target=_target(item),
                port=int(item["port"]),
                service=str(item["service"]),
            )
            findings[finding.target.host, finding.port, finding.check_id] = finding
        scan = data["scan"]
        options = scan["options"]
        return cls(
            started_at=datetime.fromisoformat(scan["started_at"]),
            hosts=frozenset(hosts),
            ports=frozenset(parse_ports(options["ports"])),
            banners=bool(options.get("banners", True)),
            open_ports=open_ports,
            findings=findings,
        )


@dataclass(frozen=True, slots=True)
class ScanDiff:
    """Changes between two scans, limited to the hosts and ports that both probed."""

    since: datetime  # when the earlier scan started
    until: datetime  # when the later scan started
    opened: tuple[OpenPort, ...] = ()
    closed: tuple[OpenPort, ...] = ()
    changed: tuple[tuple[OpenPort, OpenPort], ...] = ()  # (before, after): new service or banner
    new_findings: tuple[Finding, ...] = ()
    resolved_findings: tuple[Finding, ...] = ()
    uncompared_hosts: int = 0  # hosts that only one of the scans probed
    uncompared_ports: int = 0  # ports that only one of the scans probed
    reachability_only: bool = False  # one scan had no banners: only open ports were compared

    @property
    def is_empty(self) -> bool:
        return not any(
            (self.opened, self.closed, self.changed, self.new_findings, self.resolved_findings)
        )


def load_snapshot(path: Path) -> Snapshot:
    """Read a JSON report written with ``-o FILE.json``."""
    try:
        return Snapshot.from_json(json.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise BaselineError(f"cannot read {path}: {exc.strerror or exc}") from None
    except (KeyError, TypeError, ValueError):  # not JSON at all, or JSON of another shape
        raise BaselineError(
            f"{path} is not a SiberRecon JSON report (write one with -o FILE.json)"
        ) from None


def compare(before: Snapshot, after: Snapshot) -> ScanDiff:
    """What changed from *before* to *after* on the hosts and ports that both scans probed."""
    hosts = before.hosts & after.hosts
    ports = before.ports & after.ports

    def compared(target: Target, port: int) -> bool:
        return target.host in hosts and port in ports

    # A scan with --no-banners records no banners and finds less. Next to a full scan every
    # banner would look changed and most findings resolved (or new), so only reachability
    # is compared then.
    reachability_only = before.banners != after.banners

    opened = [
        port
        for key, port in after.open_ports.items()
        if key not in before.open_ports and compared(port.target, port.port)
    ]
    closed = [
        port
        for key, port in before.open_ports.items()
        if key not in after.open_ports and compared(port.target, port.port)
    ]
    changed = [
        (port, after.open_ports[key])
        for key, port in before.open_ports.items()
        if key in after.open_ports and port.summary != after.open_ports[key].summary
    ]
    new_findings = [
        finding
        for key, finding in after.findings.items()
        if key not in before.findings and compared(finding.target, finding.port)
    ]
    resolved_findings = [
        finding
        for key, finding in before.findings.items()
        if key not in after.findings and compared(finding.target, finding.port)
    ]
    if reachability_only:
        changed, new_findings, resolved_findings = [], [], []
    return ScanDiff(
        since=before.started_at,
        until=after.started_at,
        opened=tuple(sorted(opened, key=_port_order)),
        closed=tuple(sorted(closed, key=_port_order)),
        changed=tuple(sorted(changed, key=lambda pair: _port_order(pair[1]))),
        new_findings=tuple(sorted(new_findings, key=_finding_order)),
        resolved_findings=tuple(sorted(resolved_findings, key=_finding_order)),
        uncompared_hosts=len(before.hosts ^ after.hosts),
        uncompared_ports=len(before.ports ^ after.ports),
        reachability_only=reachability_only,
    )


def _target(entry: Mapping[str, Any]) -> Target:
    """The target of a JSON host or finding entry; the address must be an IP address."""
    return Target(str(entry["host"]), str(ipaddress.ip_address(entry["address"])))


def _port_order(port: OpenPort) -> tuple[tuple[int, int], int]:
    return port.target.sort_key, port.port


def _finding_order(finding: Finding) -> tuple[int, tuple[int, int], int, str]:
    """Most severe first, in the same order as the findings table."""
    return -finding.severity.weight, finding.target.sort_key, finding.port, finding.check_id
