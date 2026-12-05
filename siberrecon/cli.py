"""Command-line interface: argument parsing, progress display and result tables."""

from __future__ import annotations

import argparse
import math
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Literal

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from siberrecon import __version__
from siberrecon.audit import all_checks, audit
from siberrecon.diff import BaselineError, ScanDiff, Snapshot, compare, load_snapshot
from siberrecon.models import (
    Finding,
    HostResult,
    PortResult,
    PortState,
    ScanReport,
    Severity,
    Target,
)
from siberrecon.ports import PRESETS, PortSpecError, parse_ports
from siberrecon.reporting import (
    ReportError,
    partition_hosts,
    renderer_for,
    visible_ports,
    write_report,
)
from siberrecon.scanner import DEFAULT_TIMEOUT, DEFAULT_WORKERS, MAX_WORKERS, Scanner
from siberrecon.system import scanner_context
from siberrecon.targets import TargetError, parse_targets

EXIT_OK = 0
EXIT_FINDINGS = 1  # --fail-on threshold reached
EXIT_ERROR = 2  # invalid input or a report that could not be written
EXIT_INTERRUPTED = 130

SEVERITY_BADGES = {
    Severity.CRITICAL: "bold white on red3",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold dark_orange",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim",
}
SEVERITY_TEXT = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "dark_orange",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
STATE_STYLES = {PortState.OPEN: "bold green", PortState.CLOSED: "dim", PortState.FILTERED: "yellow"}

EPILOG = f"""\
examples:
  siberrecon                                     common ports on this machine
  siberrecon -t 192.168.1.0/24 -p web,remote     sweep a subnet for web and remote access
  siberrecon -t example.com -p 1-1024 -o report.html -o report.json
  siberrecon -t 10.0.0.5 -p- --no-banners        all 65535 ports, connect only
  siberrecon -t staging.internal --fail-on high  CI gate: exit 1 on high/critical findings
  siberrecon --baseline last.json -o last.json   what changed since last.json, then update it
  siberrecon --diff monday.json friday.json      compare two saved JSON reports

port presets: {", ".join(PRESETS)}
exit codes:   0 ok, 1 --fail-on threshold reached, 2 error, 130 interrupted

Only scan systems you own or are explicitly authorised to test.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siberrecon",
        description="Network reconnaissance and exposure audit: concurrent TCP scanning, "
        "service fingerprinting, TLS inspection and prioritised security findings.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-t",
        "--target",
        dest="targets",
        action="append",
        metavar="SPEC",
        help="IP, hostname or CIDR; comma-separated or repeated (default: 127.0.0.1)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="common",
        metavar="SPEC",
        help="ports, ranges and presets, e.g. 22,80,8000-8100 or web,db; "
        "- for all (default: common)",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_TIMEOUT,
        metavar="SEC",
        help=f"connect and read timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=_worker_count,
        default=DEFAULT_WORKERS,
        metavar="N",
        help=f"concurrent connections, 1-{MAX_WORKERS} (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--no-banners",
        action="store_true",
        help="only test reachability: skip banner grabbing, probes and TLS inspection",
    )
    parser.add_argument(
        "-a", "--show-all", action="store_true", help="also list closed and filtered ports"
    )
    parser.add_argument(
        "-o",
        "--output",
        action="append",
        type=Path,
        metavar="FILE",
        help="write a report: .json, .csv, .md/.txt or .html (repeatable)",
    )
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument(
        "--baseline",
        type=Path,
        metavar="FILE",
        help="compare the scan with an earlier JSON report and list what changed",
    )
    comparison.add_argument(
        "--diff",
        nargs=2,
        type=Path,
        metavar=("OLD", "NEW"),
        help="compare two JSON reports without scanning, then exit",
    )
    parser.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        metavar="SEVERITY",
        help="exit with code 1 if a finding (with --baseline or --diff: a new finding) "
        "is at least this severe: " + ", ".join(severity.value for severity in Severity),
    )
    parser.add_argument(
        "--list-checks", action="store_true", help="list the built-in audit checks and exit"
    )
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None, *, console: Console | None = None) -> int:
    """Run the CLI and return the process exit code."""
    args = build_parser().parse_args(argv)
    color_system: Literal["auto"] | None = None if args.no_color else "auto"
    console = console or Console(highlight=False, color_system=color_system)
    errors = Console(stderr=True, highlight=False, color_system=color_system)

    if args.list_checks:
        console.print(_checks_table())
        return EXIT_OK

    if args.diff:
        old, new = args.diff
        return _diff_reports(console, errors, old, new, fail_on=args.fail_on)

    try:
        targets = parse_targets(args.targets or ["127.0.0.1"])
        ports = parse_ports(args.ports)
        for path in args.output or []:
            renderer_for(path)  # reject unsupported formats before a long scan, not after
        # Read the baseline now: a bad file should fail before the scan, and -o may overwrite it.
        baseline = load_snapshot(args.baseline) if args.baseline else None
    except (TargetError, PortSpecError, ReportError, BaselineError) as exc:
        errors.print(Text.assemble(("error: ", "bold red"), str(exc)))
        return EXIT_ERROR

    scanner = Scanner(timeout=args.timeout, workers=args.workers, grab_banners=not args.no_banners)
    console.print(_header(targets, ports, args))
    started = datetime.now().astimezone()
    try:
        hosts = _scan(console, scanner, targets, ports)
    except KeyboardInterrupt:
        errors.print("[yellow]Scan interrupted.[/]")
        return EXIT_INTERRUPTED

    report = ScanReport(
        hosts=hosts,
        findings=audit(hosts),
        started_at=started,
        finished_at=datetime.now().astimezone(),
        port_count=len(ports),
        options={
            "targets": ", ".join(args.targets or ["127.0.0.1"]),
            "ports": args.ports,
            "timeout": args.timeout,
            "workers": args.workers,
            "banners": not args.no_banners,
        },
        scanner_host=scanner_context(),
    )
    render_results(console, report, show_all=args.show_all)
    changes = None
    if baseline is not None:
        changes = compare(baseline, Snapshot.from_report(report))
        console.print()
        render_changes(console, changes)

    status = EXIT_OK
    for path in args.output or []:
        try:
            write_report(report, path, all_ports=args.show_all)
        except OSError as exc:
            errors.print(Text.assemble(("error: ", "bold red"), f"cannot write {path}: {exc}"))
            status = EXIT_ERROR
        else:
            console.print(Text.assemble(("✔ ", "green"), "report written to ", (str(path), "bold")))

    if status == EXIT_OK:
        # Findings that the baseline already had are known, so with a baseline only new ones count.
        gated = report.findings if changes is None else changes.new_findings
        status = _fail_on(console, gated, args.fail_on, new=changes is not None)
    return status


def render_results(console: Console, report: ScanReport, *, show_all: bool = False) -> None:
    """Print per-host port tables, the findings table and a one-line summary."""
    detailed, quiet, silent = partition_hosts(report.hosts, show_all)
    for host in detailed:
        console.print()
        console.print(_host_heading(host))
        console.print(_ports_table(visible_ports(host, show_all)))
    if quiet:
        console.print(Text.assemble(("up, no open ports: ", "dim"), _host_list(quiet)))
    if silent:
        console.print(Text.assemble(("no response: ", "dim"), _host_list(silent)))
    if report.findings:
        console.print()
        console.print(_findings_table(report.findings))
    console.print()
    console.print(_summary(report))
    if report.findings and any(host.target.is_loopback for host in report.hosts):
        console.print(
            "note: loopback targets are only reachable from this machine, so exposure "
            "findings describe local reachability.",
            style="dim",
        )


def render_changes(console: Console, changes: ScanDiff) -> None:
    """Print what changed between two scans, then a one-line summary."""
    if not changes.is_empty:
        console.print(_changes_table(changes))
        console.print()
    console.print(_changes_summary(changes))
    skipped = [
        _plural(count, noun)
        for count, noun in ((changes.uncompared_hosts, "host"), (changes.uncompared_ports, "port"))
        if count
    ]
    if skipped:
        console.print(
            f"note: not compared, since only one of the scans probed them: {', '.join(skipped)}",
            style="dim",
        )
    if changes.reachability_only:
        console.print(
            "note: only one of the scans grabbed banners (the other used --no-banners), "
            "so only opened and closed ports were compared.",
            style="dim",
        )


def _diff_reports(
    console: Console, errors: Console, old: Path, new: Path, *, fail_on: str | None
) -> int:
    """``--diff OLD NEW``: compare two saved JSON reports without scanning."""
    try:
        changes = compare(load_snapshot(old), load_snapshot(new))
    except BaselineError as exc:
        errors.print(Text.assemble(("error: ", "bold red"), str(exc)))
        return EXIT_ERROR
    render_changes(console, changes)
    return _fail_on(console, changes.new_findings, fail_on, new=True)


def _fail_on(
    console: Console, findings: Sequence[Finding], threshold: str | None, *, new: bool
) -> int:
    """EXIT_FINDINGS when a finding reaches the --fail-on threshold, otherwise EXIT_OK."""
    if threshold is None:
        return EXIT_OK
    level = Severity(threshold)
    failing = [finding for finding in findings if finding.severity.weight >= level.weight]
    if not failing:
        return EXIT_OK
    kind = "new finding(s)" if new else "finding(s)"
    console.print(
        Text(f"✘ {len(failing)} {kind} at or above '{level}' (--fail-on)", style="bold red")
    )
    return EXIT_FINDINGS


def _scan(
    console: Console, scanner: Scanner, targets: list[Target], ports: list[int]
) -> list[HostResult]:
    if not console.is_terminal:
        return scanner.scan(targets, ports)
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning", total=len(targets) * len(ports))
        found = 0

        def on_result(_target: Target, result: PortResult) -> None:
            nonlocal found
            if result.state is PortState.OPEN:
                found += 1
                progress.update(task, description=f"Scanning · {found} open")
            progress.advance(task)

        return scanner.scan(targets, ports, on_result=on_result)


def _header(targets: list[Target], ports: list[int], args: argparse.Namespace) -> Panel:
    target = targets[0].label if len(targets) == 1 else f"{len(targets)} hosts"
    text = Text.assemble(
        ("SiberRecon ", "bold cyan"),
        (__version__, "cyan"),
        ("  network reconnaissance & exposure audit\n", "dim"),
        ("target ", "dim"),
        (target, "bold"),
        ("   ports ", "dim"),
        f"{len(ports)} ({args.ports})",
        ("   timeout ", "dim"),
        f"{args.timeout:g}s",
        ("   workers ", "dim"),
        str(args.workers),
    )
    if args.no_banners:
        text.append("   banners off", style="dim")
    return Panel(text, box=box.ROUNDED, border_style="cyan", expand=False)


def _host_heading(host: HostResult) -> Text:
    states = " · ".join(f"{host.count(state)} {state.value}" for state in PortState)
    dot = ("● ", "green" if host.is_up else "red")
    return Text.assemble(dot, (host.target.label, "bold"), "   ", (states, "dim"))


def _ports_table(ports: list[PortResult]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="bold")
    table.add_column("PORT", justify="right", style="cyan", no_wrap=True)
    table.add_column("STATE", no_wrap=True)
    table.add_column("SERVICE", no_wrap=True)
    table.add_column("DETAILS", overflow="fold")
    for port in ports:
        table.add_row(
            f"{port.port}/tcp",
            Text(port.state.value, style=STATE_STYLES[port.state]),
            Text(port.service),
            Text(port.details),
        )
    return table


def _findings_table(findings: list[Finding]) -> Table:
    table = Table(
        title="Findings",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        header_style="bold",
    )
    table.add_column("SEVERITY", no_wrap=True)
    table.add_column("WHERE", style="cyan", no_wrap=True)
    table.add_column("FINDING")
    for finding in findings:
        table.add_row(
            _badge(finding.severity),
            Text(_where(finding.target.address, finding.port)),
            Text.assemble(
                (finding.title, "bold"),
                "\n",
                (finding.detail, "dim"),
                "\n",
                ("→ ", "green"),
                finding.recommendation,
            ),
        )
    return table


def _summary(report: ScanReport) -> Text:
    text = Text.assemble(
        ("Done", "bold"),
        f" in {report.duration:.2f}s · {len(report.hosts_up)}/{len(report.hosts)} hosts up · "
        f"{report.open_port_count} open ports · {len(report.findings)} findings",
    )
    counts = report.severity_counts()
    parts = [(f"{counts[s]} {s.value}", SEVERITY_TEXT[s]) for s in Severity if counts[s]]
    if parts:
        text.append(" (")
        for index, (label, style) in enumerate(parts):
            if index:
                text.append(", ")
            text.append(label, style=style)
        text.append(")")
    return text


def _changes_table(changes: ScanDiff) -> Table:
    table = Table(
        title="Changes",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        show_edge=False,
        pad_edge=False,
        header_style="bold",
    )
    table.add_column("CHANGE", no_wrap=True)
    table.add_column("WHERE", style="cyan", no_wrap=True)
    table.add_column("WHAT")
    for label, style, ports in (
        ("+ opened", "yellow", changes.opened),
        ("- closed", "green", changes.closed),
    ):
        for port in ports:
            table.add_row(
                Text(label, style=style),
                Text(_where(port.target.host, port.port)),
                Text(port.summary),
            )
    for before, after in changes.changed:
        table.add_row(
            Text("~ changed", style="cyan"),
            Text(_where(after.target.host, after.port)),
            Text(f"{before.summary} → {after.summary}"),
        )
    for label, style, findings in (
        ("+ finding", "bold red", changes.new_findings),
        ("- resolved", "green", changes.resolved_findings),
    ):
        for finding in findings:
            table.add_row(
                Text(label, style=style),
                Text(_where(finding.target.host, finding.port)),
                Text.assemble(_badge(finding.severity), " ", finding.title),
            )
    return table


def _changes_summary(changes: ScanDiff) -> Text:
    """``Compared 2026-12-04 21:00 → 2026-12-05 21:00 · 1 port opened · 1 new finding``"""
    text = Text.assemble(
        ("Compared", "bold"), f" {_moment(changes.since)} → {_moment(changes.until)}"
    )
    counts = (
        (len(changes.opened), "port", " opened"),
        (len(changes.closed), "port", " closed"),
        (len(changes.changed), "port", " changed"),
        (len(changes.new_findings), "new finding", ""),
        (len(changes.resolved_findings), "finding", " resolved"),
    )
    for count, noun, verb in counts:
        if count:
            text.append(f" · {_plural(count, noun)}{verb}")
    if changes.is_empty:
        text.append(" · ")
        text.append("no changes", style="green")
    return text


def _badge(severity: Severity) -> Text:
    return Text(f" {severity.value.upper()} ", style=SEVERITY_BADGES[severity])


def _where(host: str, port: int) -> str:
    """``10.0.0.5:22``; an IPv6 address gets brackets: ``[2001:db8::5]:22``."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _moment(moment: datetime) -> str:
    """When a scan started, in this machine's time zone, to the minute."""
    return f"{moment.astimezone():%Y-%m-%d %H:%M}"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _host_list(hosts: list[HostResult], limit: int = 8) -> str:
    labels = [host.target.label for host in hosts[:limit]]
    if len(hosts) > limit:
        labels.append(f"… (+{len(hosts) - limit} more)")
    return ", ".join(labels)


def _checks_table() -> Table:
    table = Table(
        title="Built-in audit checks",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        show_edge=False,
        header_style="bold",
    )
    table.add_column("SEVERITY", no_wrap=True)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("FINDING")
    table.add_column("TRIGGERED BY", style="dim")
    for check, trigger in all_checks():
        table.add_row(_badge(check.severity), check.id, check.title, trigger)
    return table


def _positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError("must be a positive number")
    return value


def _worker_count(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if not 1 <= value <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_WORKERS}")
    return value
