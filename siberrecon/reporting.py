"""Report writers: JSON, CSV, Markdown and a self-contained HTML page.

Banners and headers come from remote services, so they are untrusted. The
HTML report escapes every value and ships a Content-Security-Policy that
forbids scripts, CSV cells are guarded against spreadsheet formula injection,
and Markdown cells are escaped so a banner cannot break a table or smuggle
in markup.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Iterable
from dataclasses import asdict
from datetime import datetime
from html import escape
from pathlib import Path
from string import Template
from typing import Any

from siberrecon import __version__
from siberrecon.models import Finding, HostResult, PortResult, PortState, ScanReport, Severity

Renderer = Callable[[ScanReport, bool], str]


class ReportError(ValueError):
    """Raised for an unsupported report format."""


def write_report(report: ScanReport, path: Path, *, all_ports: bool = False) -> Path:
    """Write *report* to *path*; the file extension selects the format."""
    renderer = renderer_for(path)
    path.write_text(renderer(report, all_ports), encoding="utf-8", newline="")
    return path


def renderer_for(path: Path) -> Renderer:
    """Return the renderer for *path*'s extension, or raise :class:`ReportError`."""
    try:
        return _RENDERERS[path.suffix.lower()]
    except KeyError:
        supported = ", ".join(_RENDERERS)
        raise ReportError(f"unsupported report format {path.name!r} (use {supported})") from None


def visible_ports(host: HostResult, all_ports: bool = False) -> list[PortResult]:
    """Ports worth listing: open ones, or every probed port with *all_ports*."""
    return host.ports if all_ports else host.open_ports


def partition_hosts(
    hosts: Iterable[HostResult], all_ports: bool = False
) -> tuple[list[HostResult], list[HostResult], list[HostResult]]:
    """Split hosts into (with ports to list, up but nothing to list, no response)."""
    detailed: list[HostResult] = []
    quiet: list[HostResult] = []
    silent: list[HostResult] = []
    for host in hosts:
        if visible_ports(host, all_ports):
            detailed.append(host)
        elif host.is_up:
            quiet.append(host)
        else:
            silent.append(host)
    return detailed, quiet, silent


def timestamp(moment: datetime) -> str:
    return moment.isoformat(sep=" ", timespec="seconds")


# --- JSON -------------------------------------------------------------------


def to_dict(report: ScanReport, all_ports: bool = False) -> dict[str, Any]:
    """Machine-readable representation of a report (the JSON schema)."""
    counts = report.severity_counts()
    return {
        "tool": {"name": "SiberRecon", "version": __version__},
        "scan": {
            "started_at": report.started_at.isoformat(timespec="seconds"),
            "finished_at": report.finished_at.isoformat(timespec="seconds"),
            "duration_seconds": round(report.duration, 3),
            "options": report.options,
            "scanner_host": report.scanner_host,
        },
        "summary": {
            "hosts": len(report.hosts),
            "hosts_up": len(report.hosts_up),
            "ports_per_host": report.port_count,
            "open_ports": report.open_port_count,
            "findings": {severity.value: counts[severity] for severity in Severity},
        },
        "hosts": [
            {
                "host": host.target.host,
                "address": host.target.address,
                "status": "up" if host.is_up else "no-response",
                "port_states": {state.value: host.count(state) for state in PortState},
                "ports": [_port_dict(port) for port in visible_ports(host, all_ports)],
            }
            for host in report.hosts
        ],
        "findings": [_finding_dict(finding) for finding in report.findings],
    }


def render_json(report: ScanReport, all_ports: bool = False) -> str:
    return json.dumps(to_dict(report, all_ports), indent=2, ensure_ascii=False) + "\n"


def _port_dict(port: PortResult) -> dict[str, Any]:
    tls: dict[str, Any] | None = None
    if port.tls is not None:
        tls = asdict(port.tls)
        tls["not_after"] = port.tls.not_after.isoformat() if port.tls.not_after else None
        tls["days_left"] = port.tls.days_left()
    return {
        "port": port.port,
        "protocol": "tcp",
        "state": port.state.value,
        "reason": port.reason,
        "service": port.service,
        "banner": port.banner,
        "latency_ms": port.latency_ms,
        "http": asdict(port.http) if port.http else None,
        "tls": tls,
        "ssh": asdict(port.ssh) if port.ssh else None,
    }


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.check_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "host": finding.target.host,
        "address": finding.target.address,
        "port": finding.port,
        "service": finding.service,
        "detail": finding.detail,
        "recommendation": finding.recommendation,
    }


# --- CSV --------------------------------------------------------------------

CSV_FIELDS = (
    "host",
    "address",
    "port",
    "protocol",
    "state",
    "reason",
    "service",
    "banner",
    "tls_version",
    "tls_trusted",
    "latency_ms",
    "findings",
)
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def render_csv(report: ScanReport, all_ports: bool = False) -> str:
    """One row per listed port; the findings column holds the triggered check ids."""
    checks: dict[tuple[str, int], list[str]] = {}
    for finding in report.findings:
        checks.setdefault((finding.target.address, finding.port), []).append(finding.check_id)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_FIELDS)
    for host in report.hosts:
        for port in visible_ports(host, all_ports):
            tls = port.tls
            row = (
                host.target.host,
                host.target.address,
                port.port,
                "tcp",
                port.state.value,
                port.reason,
                port.service,
                port.banner or "",
                (tls.version or "") if tls else "",
                ("yes" if tls.trusted else "no") if tls else "",
                port.latency_ms if port.latency_ms is not None else "",
                " ".join(checks.get((host.target.address, port.port), [])),
            )
            writer.writerow([csv_safe(value) for value in row])
    return buffer.getvalue()


def csv_safe(value: object) -> object:
    """Neutralise spreadsheet formula injection (OWASP "CSV Injection")."""
    if isinstance(value, str) and value.startswith(_FORMULA_TRIGGERS):
        return "'" + value
    return value


# --- Markdown ---------------------------------------------------------------

_MARKDOWN_ESCAPES = str.maketrans(
    {"\\": "\\\\", "|": "\\|", "`": "\\`", "[": "\\[", "]": "\\]", "<": "&lt;", ">": "&gt;"}
)


def md(text: object) -> str:
    """Escape a value for use inside a Markdown table cell."""
    return str(text).translate(_MARKDOWN_ESCAPES)


def render_markdown(report: ScanReport, all_ports: bool = False) -> str:
    counts = report.severity_counts()
    breakdown = ", ".join(f"{counts[s]} {s.value}" for s in Severity if counts[s]) or "none"
    lines = [
        "# SiberRecon scan report",
        "",
        f"- **Started:** {timestamp(report.started_at)}",
        f"- **Duration:** {report.duration:.2f} s",
        f"- **Hosts:** {len(report.hosts)} scanned, {len(report.hosts_up)} up",
        f"- **Ports per host:** {report.port_count}",
        f"- **Open ports:** {report.open_port_count}",
        f"- **Findings:** {len(report.findings)} ({breakdown})",
        "",
        "## Findings",
        "",
    ]
    if report.findings:
        lines += ["| Severity | Location | Finding | Recommendation |", "|---|---|---|---|"]
        lines += [
            f"| **{f.severity.value.upper()}** | {md(_location(f))} "
            f"| {md(f.title)}: {md(f.detail)} | {md(f.recommendation)} |"
            for f in report.findings
        ]
    else:
        lines.append("No findings.")

    detailed, quiet, silent = partition_hosts(report.hosts, all_ports)
    lines += ["", "## Hosts"]
    for host in detailed:
        states = " · ".join(f"{host.count(state)} {state.value}" for state in PortState)
        lines += [
            "",
            f"### {md(host.target.label)}",
            "",
            states,
            "",
            "| Port | State | Service | Details |",
            "|---|---|---|---|",
        ]
        lines += [
            f"| {p.port}/tcp | {p.state.value} | {md(p.service)} | {md(p.details)} |"
            for p in visible_ports(host, all_ports)
        ]
    if quiet:
        lines += ["", f"**Up, no open ports:** {md(', '.join(h.target.label for h in quiet))}"]
    if silent:
        lines += ["", f"**No response:** {md(', '.join(h.target.label for h in silent))}"]
    lines += [
        "",
        "---",
        "",
        f"Generated by SiberRecon {__version__}. "
        "Only scan systems you own or are explicitly authorised to test.",
        "",
    ]
    return "\n".join(lines)


def _location(finding: Finding) -> str:
    address = finding.target.address
    host = f"[{address}]" if ":" in address else address
    return f"{host}:{finding.port}"


# --- HTML -------------------------------------------------------------------

_HTML = Template(
    """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="generator" content="SiberRecon $version">
<title>SiberRecon report &middot; $started</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #f4f6f9; --surface: #ffffff; --text: #172033; --muted: #5b6577; --border: #e1e5eb;
  --head: #f8f9fb; --accent: #2f5bea;
  --open: #137a37; --closed: #8a93a3; --filtered: #a85a08;
  --critical: #8f1d14; --high: #c8321f; --medium: #b54708; --low: #0b6e8a; --info: #4f5b6d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117; --surface: #151b25; --text: #e6e9ef; --muted: #9aa4b5; --border: #263042;
    --head: #1a2130; --accent: #82a0ff; --open: #4cc477; --closed: #7d8799; --filtered: #f0a44b;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif; }
main { max-width: 1120px; margin: 0 auto; padding: 40px 20px 64px; }
header { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
  gap: 6px 24px; margin-bottom: 24px; }
h1 { font-size: 24px; margin: 0; letter-spacing: -0.01em; }
h1 span { color: var(--accent); }
h2 { font-size: 17px; margin: 36px 0 12px; }
h3 { font-size: 15px; margin: 26px 0 10px; display: flex; flex-wrap: wrap; gap: 4px 12px;
  align-items: baseline; }
.muted { color: var(--muted); font-weight: 400; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px;
  margin-bottom: 12px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; }
.card .label { color: var(--muted); font-size: 12px; text-transform: uppercase;
  letter-spacing: .05em; }
.card .value { font-size: 26px; font-weight: 650; font-variant-numeric: tabular-nums; }
.card.critical { border-top: 4px solid var(--critical); }
.card.high { border-top: 4px solid var(--high); }
.card.medium { border-top: 4px solid var(--medium); }
.card.low { border-top: 4px solid var(--low); }
.card.info { border-top: 4px solid var(--info); }
.table-wrap { overflow-x: auto; background: var(--surface); border: 1px solid var(--border);
  border-radius: 10px; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 9px 14px; border-bottom: 1px solid var(--border);
  vertical-align: baseline; }
tr:last-child td { border-bottom: 0; }
th { background: var(--head); color: var(--muted); font-size: 11.5px; font-weight: 600;
  text-transform: uppercase; letter-spacing: .05em; white-space: nowrap; }
td.nowrap { white-space: nowrap; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 999px; color: #fff;
  font-size: 11px; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }
.pill.critical { background: var(--critical); }
.pill.high { background: var(--high); }
.pill.medium { background: var(--medium); }
.pill.low { background: var(--low); }
.pill.info { background: var(--info); }
.state-open { color: var(--open); font-weight: 600; }
.state-closed { color: var(--closed); }
.state-filtered { color: var(--filtered); }
.detail { color: var(--muted); }
.fix { margin-top: 4px; }
.fix::before { content: "\\2192\\00a0"; color: var(--open); }
.note { background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 16px; color: var(--muted); }
dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: 6px 20px; margin: 0;
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px 18px; }
dl.meta dt { color: var(--muted); }
dl.meta dd { margin: 0; overflow-wrap: anywhere; }
footer { margin-top: 48px; color: var(--muted); font-size: 12.5px; }
@media (max-width: 640px) { main { padding: 24px 16px 48px; } th, td { padding: 8px 10px; } }
@media print { body { background: #fff; } .card, .table-wrap, dl.meta { break-inside: avoid; } }
</style>
</head>
<body>
<main>
<header>
  <h1><span>Siber</span>Recon scan report</h1>
  <div class="muted">$started &middot; $duration</div>
</header>
<section class="cards">$overview</section>
<section class="cards">$severities</section>
<h2>Findings</h2>
$findings
<h2>Hosts</h2>
$hosts
<h2>Scan details</h2>
$details
<footer>Generated by SiberRecon $version. Only scan systems you own or are explicitly
authorised to test.</footer>
</main>
</body>
</html>
"""
)


def render_html(report: ScanReport, all_ports: bool = False) -> str:
    counts = report.severity_counts()
    overview = "".join(
        _card(label, value)
        for label, value in (
            ("Hosts up", f"{len(report.hosts_up)} / {len(report.hosts)}"),
            ("Ports per host", str(report.port_count)),
            ("Open ports", str(report.open_port_count)),
            ("Findings", str(len(report.findings))),
        )
    )
    severities = "".join(
        _card(severity.value.title(), str(counts[severity]), severity.value)
        for severity in Severity
    )
    return _HTML.substitute(
        version=escape(__version__),
        started=escape(timestamp(report.started_at)),
        duration=escape(f"{report.duration:.2f} s"),
        overview=overview,
        severities=severities,
        findings=_html_findings(report.findings),
        hosts=_html_hosts(report.hosts, all_ports),
        details=_html_details(report),
    )


def _card(label: str, value: str, css_class: str = "") -> str:
    return (
        f'<div class="card {escape(css_class)}"><div class="label">{escape(label)}</div>'
        f'<div class="value">{escape(value)}</div></div>'
    )


def _html_findings(findings: list[Finding]) -> str:
    if not findings:
        return '<p class="note">No findings.</p>'
    rows = "".join(
        "<tr>"
        f'<td><span class="pill {f.severity.value}">{escape(f.severity.value)}</span></td>'
        f'<td class="nowrap mono">{escape(_location(f))}<div class="detail">'
        f"{escape(f.service)}</div></td>"
        f"<td><strong>{escape(f.title)}</strong>"
        f'<div class="detail">{escape(f.detail)}</div>'
        f'<div class="fix">{escape(f.recommendation)}</div></td>'
        "</tr>"
        for f in findings
    )
    return (
        '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Location</th>'
        f"<th>Finding &amp; recommendation</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _html_hosts(hosts: list[HostResult], all_ports: bool) -> str:
    detailed, quiet, silent = partition_hosts(hosts, all_ports)
    parts: list[str] = []
    for host in detailed:
        states = " &middot; ".join(f"{host.count(state)} {state.value}" for state in PortState)
        rows = "".join(
            "<tr>"
            f'<td class="nowrap mono">{port.port}/tcp</td>'
            f'<td class="state-{port.state.value}">{escape(port.state.value)}</td>'
            f"<td>{escape(port.service)}</td>"
            f'<td class="mono">{escape(port.details)}</td>'
            f'<td class="nowrap">{_latency(port)}</td>'
            "</tr>"
            for port in visible_ports(host, all_ports)
        )
        parts.append(
            f'<h3>{escape(host.target.label)} <span class="muted">{states}</span></h3>'
            '<div class="table-wrap"><table><thead><tr><th>Port</th><th>State</th>'
            "<th>Service</th><th>Details</th><th>Latency</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>"
        )
    for label, group in (("Up, no open ports", quiet), ("No response", silent)):
        if group:
            names = ", ".join(host.target.label for host in group)
            parts.append(f'<p class="note"><strong>{label}:</strong> {escape(names)}</p>')
    return "\n".join(parts) or '<p class="note">No hosts scanned.</p>'


def _latency(port: PortResult) -> str:
    return f"{port.latency_ms:.1f} ms" if port.latency_ms is not None else ""


_LABELS = {"os": "OS", "local_ip": "local IP", "python": "Python", "timeout": "timeout (s)"}


def _label(key: str) -> str:
    return _LABELS.get(key, key.replace("_", " "))


def _display(value: object) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _html_details(report: ScanReport) -> str:
    items = {
        "Started": timestamp(report.started_at),
        "Finished": timestamp(report.finished_at),
        **{_label(key).capitalize(): _display(value) for key, value in report.options.items()},
        **{f"Scanner {_label(key)}": value for key, value in report.scanner_host.items()},
    }
    rows = "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}</dd>" for k, v in items.items())
    return f'<dl class="meta">{rows}</dl>'


_RENDERERS: dict[str, Renderer] = {
    ".json": render_json,
    ".csv": render_csv,
    ".md": render_markdown,
    ".txt": render_markdown,
    ".html": render_html,
}
