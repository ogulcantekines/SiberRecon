from __future__ import annotations

import dataclasses
import json
from datetime import timedelta
from pathlib import Path

import pytest

from siberrecon.audit import audit
from siberrecon.diff import BaselineError, ScanDiff, Snapshot, compare, load_snapshot
from siberrecon.models import HostResult, PortResult, PortState, ScanReport, Target
from siberrecon.reporting import to_dict, write_report


def rescan(report: ScanReport, hosts: list[HostResult], **options: object) -> ScanReport:
    """The same scan a day later, with new host results and audit findings."""
    later = report.started_at + timedelta(days=1)
    return dataclasses.replace(
        report,
        hosts=hosts,
        findings=audit(hosts, now=later),
        started_at=later,
        finished_at=later + timedelta(seconds=2),
        options={**report.options, **options},
    )


def with_results(host: HostResult, *results: PortResult) -> HostResult:
    """A copy of *host* in which *results* replace the earlier results for those ports."""
    replaced = {result.port: result for result in results}
    return HostResult(host.target, [replaced.get(port.port, port) for port in host.ports])


@pytest.fixture
def changes(sample_report: ScanReport) -> ScanDiff:
    """A day later SSH was upgraded, telnet was switched off and MySQL was opened."""
    web, silent = sample_report.hosts
    web = with_results(
        web,
        PortResult(22, PortState.OPEN, "syn-ack", "ssh", "SSH-2.0-OpenSSH_10.0"),
        PortResult(23, PortState.CLOSED, "conn-refused", "telnet"),
        PortResult(3306, PortState.OPEN, "syn-ack", "mysql", "MySQL 8.4.3"),
    )
    later = rescan(sample_report, [web, silent])
    return compare(Snapshot.from_report(sample_report), Snapshot.from_report(later))


def test_snapshot_reads_the_json_report(sample_report: ScanReport) -> None:
    snapshot = Snapshot.from_report(sample_report)
    assert snapshot.started_at == sample_report.started_at
    assert snapshot.hosts == {"web.internal", "10.0.0.6"}
    assert snapshot.ports == {22, 23, 80, 443, 3306, 6379}
    assert sorted(snapshot.open_ports) == [("web.internal", port) for port in (22, 23, 80, 443)]
    assert set(snapshot.findings.values()) == set(sample_report.findings)


def test_identical_scans_have_no_changes(sample_report: ScanReport) -> None:
    snapshot = Snapshot.from_report(sample_report)
    changes = compare(snapshot, snapshot)
    assert changes.is_empty
    assert (changes.uncompared_hosts, changes.uncompared_ports) == (0, 0)


def test_opened_closed_and_changed_ports(changes: ScanDiff) -> None:
    assert [port.port for port in changes.opened] == [3306]
    assert [port.port for port in changes.closed] == [23]
    [(before, after)] = changes.changed
    assert before.summary == "ssh · SSH-2.0-OpenSSH_9.9"
    assert after.summary == "ssh · SSH-2.0-OpenSSH_10.0"


def test_new_and_resolved_findings(changes: ScanDiff) -> None:
    assert [finding.check_id for finding in changes.new_findings] == ["exposed-database"]
    assert [finding.check_id for finding in changes.resolved_findings] == ["cleartext-remote-shell"]
    assert changes.until - changes.since == timedelta(days=1)


def test_ports_that_only_one_scan_probed_are_not_compared(sample_report: ScanReport) -> None:
    # Today's scan only probes 22, 80 and 443, so telnet on 23 is unknown, not closed.
    narrow = [
        HostResult(host.target, [port for port in host.ports if port.port in {22, 80, 443}])
        for host in sample_report.hosts
    ]
    later = rescan(sample_report, narrow, ports="22,80,443")
    changes = compare(Snapshot.from_report(sample_report), Snapshot.from_report(later))
    assert changes.is_empty
    assert changes.uncompared_ports == 3  # 23, 3306 and 6379


def test_hosts_that_only_one_scan_probed_are_not_compared(sample_report: ScanReport) -> None:
    later = rescan(sample_report, sample_report.hosts[1:])  # web.internal was left out
    changes = compare(Snapshot.from_report(sample_report), Snapshot.from_report(later))
    assert changes.is_empty
    assert changes.uncompared_hosts == 1


def test_hosts_are_matched_by_the_name_they_were_scanned_as(sample_report: ScanReport) -> None:
    web, silent = sample_report.hosts
    moved = HostResult(Target("web.internal", "10.0.0.50"), web.ports)  # new IP, same server
    later = rescan(sample_report, [moved, silent])
    changes = compare(Snapshot.from_report(sample_report), Snapshot.from_report(later))
    assert changes.is_empty


def test_a_scan_without_banners_is_only_compared_for_reachability(
    sample_report: ScanReport,
) -> None:
    # --no-banners: the same ports answer, but without banners, HTTP or TLS details.
    bare = [
        HostResult(
            host.target,
            [dataclasses.replace(port, banner=None, http=None, tls=None) for port in host.ports],
        )
        for host in sample_report.hosts
    ]
    later = rescan(sample_report, bare, banners=False)
    changes = compare(Snapshot.from_report(sample_report), Snapshot.from_report(later))
    assert changes.reachability_only
    assert changes.is_empty  # no "changed" banners, no "resolved" TLS or HTTP findings


@pytest.mark.parametrize("all_ports", [False, True])
def test_load_snapshot_reads_a_saved_report(
    sample_report: ScanReport, tmp_path: Path, all_ports: bool
) -> None:
    # With --show-all the report also lists closed and filtered ports; only open ones count.
    path = write_report(sample_report, tmp_path / "scan.json", all_ports=all_ports)
    assert load_snapshot(path) == Snapshot.from_report(sample_report)


@pytest.mark.parametrize(
    "content",
    [
        "host,address,port\n",  # a CSV report
        '{"hello": "world"}',
        "[1, 2, 3]",
        '{"tool": {"name": "SomethingElse"}}',
    ],
)
def test_load_snapshot_rejects_other_files(content: str, tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(BaselineError, match="is not a SiberRecon JSON report"):
        load_snapshot(path)


def test_load_snapshot_rejects_a_corrupted_report(
    sample_report: ScanReport, tmp_path: Path
) -> None:
    data = to_dict(sample_report)
    data["findings"][0]["severity"] = "urgent"
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(BaselineError, match="is not a SiberRecon JSON report"):
        load_snapshot(path)


def test_load_snapshot_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(BaselineError, match="cannot read"):
        load_snapshot(tmp_path / "missing.json")
