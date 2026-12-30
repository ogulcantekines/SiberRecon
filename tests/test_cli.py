from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from siberrecon import __version__
from siberrecon.audit import audit
from siberrecon.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_INTERRUPTED, EXIT_OK, main
from siberrecon.lab import Lab
from siberrecon.models import PortResult, PortState, ScanReport
from siberrecon.reporting import write_report
from siberrecon.scanner import Scanner

FAST = ["--timeout", "0.5"]


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    """Run the CLI and return its exit code, stdout and stderr.

    rich pads table cells and wraps long lines at the console width, so whitespace is
    collapsed to single spaces: the tests compare text, not layout.
    """
    code = main(argv)
    captured = capsys.readouterr()
    return code, " ".join(captured.out.split()), " ".join(captured.err.split())


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_list_checks(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["--list-checks"], capsys)
    assert code == EXIT_OK
    assert "redis-no-auth" in out
    assert "exposed-docker-api" in out
    assert "tls-sslv3" in out
    assert "tls-deprecated-version" in out
    assert "tls-insecure-cipher" in out
    assert "tls-weak-cipher" in out
    for check in (
        "ssh-protocol-1",
        "ssh-insecure-algorithm",
        "ssh-weak-algorithm",
        "http-security-headers",
        "cve-2024-6387",
        "cve-2014-0160",
    ):
        assert check in out


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["-p", "70000"], "out of range"),
        (["-t", "10.0.0.0/8"], "the limit is"),
        (["-t", "no-such-host.invalid"], "cannot resolve"),
        (["-o", "report.pdf"], "unsupported report format"),
        (["--baseline", "no-such-baseline.json"], "cannot read"),
    ],
)
def test_invalid_input_fails_before_scanning(
    argv: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(argv, capsys)
    assert code == EXIT_ERROR
    assert message in err
    assert out == ""  # nothing was scanned


@pytest.mark.parametrize(
    "argv",
    [
        ["--timeout", "0"],
        ["--timeout", "nan"],
        ["-w", "0"],
        ["--baseline", "a.json", "--diff", "a.json", "b.json"],  # one comparison at a time
    ],
)
def test_invalid_options_are_rejected_by_argparse(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    assert exit_info.value.code == 2


def test_scan_with_reports(lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ports = ",".join(str(lab.running[name]) for name in ("ftp", "ssh", "telnet", "http"))
    outputs = [tmp_path / name for name in ("r.json", "r.csv", "r.md", "r.html")]
    argv = ["-t", "127.0.0.1", "-p", ports, *FAST]
    for path in outputs:
        argv += ["-o", str(path)]

    code, out, _ = run(argv, capsys)

    assert code == EXIT_OK
    assert "SSH-2.0-OpenSSH_7.4" in out
    assert "Cleartext remote shell reachable" in out
    assert "4 open ports" in out
    assert "loopback targets" in out
    assert all(path.exists() for path in outputs)
    data = json.loads(outputs[0].read_text(encoding="utf-8"))
    assert data["summary"]["open_ports"] == 4
    assert data["scan"]["options"]["ports"] == ports


def test_show_all_lists_closed_ports(free_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["-p", str(free_port), "--show-all", "--no-color", *FAST], capsys)
    assert code == EXIT_OK
    assert f"{free_port}/tcp" in out
    assert "closed" in out


def test_quiet_host_summary(free_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["-p", str(free_port), *FAST], capsys)
    assert code == EXIT_OK
    assert "up, no open ports: 127.0.0.1" in out
    assert "0 findings" in out


@pytest.mark.parametrize(
    ("threshold", "expected"), [("high", EXIT_FINDINGS), ("critical", EXIT_OK)]
)
def test_fail_on_threshold(
    lab: Lab, threshold: str, expected: int, capsys: pytest.CaptureFixture[str]
) -> None:
    telnet = str(lab.running["telnet"])  # one HIGH finding, nothing critical
    code, out, _ = run(["-p", telnet, "--fail-on", threshold, *FAST], capsys)
    assert code == expected
    assert ("--fail-on" in out) == (expected == EXIT_FINDINGS)


def test_baseline_reports_changes_and_fails_only_on_new_findings(
    lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ssh, telnet = (str(lab.running[name]) for name in ("ssh", "telnet"))
    last = tmp_path / "last.json"
    assert run(["-p", f"{ssh},{telnet}", "-o", str(last), *FAST], capsys)[0] == EXIT_OK

    # Edit the saved report as if telnet had still been switched off back then.
    data = json.loads(last.read_text(encoding="utf-8"))
    host = data["hosts"][0]
    host["ports"] = [port for port in host["ports"] if port["service"] != "telnet"]
    data["findings"] = [item for item in data["findings"] if item["service"] != "telnet"]
    last.write_text(json.dumps(data), encoding="utf-8")

    # The nightly command: compare with last.json, then replace it with this scan.
    nightly = ["-p", f"{ssh},{telnet}", "--baseline", str(last), "-o", str(last)]
    nightly += ["--fail-on", "high", *FAST]
    code, out, _ = run(nightly, capsys)
    assert code == EXIT_FINDINGS
    assert f"+ opened 127.0.0.1:{telnet} telnet" in out
    assert f"+ finding 127.0.0.1:{telnet} HIGH Cleartext remote shell reachable" in out
    assert "1 port opened · 1 new finding" in out
    assert "1 new finding(s) at or above 'high'" in out

    # The next night the telnet finding is already in the baseline, so it is not new.
    code, out, _ = run(nightly, capsys)
    assert code == EXIT_OK
    assert "no changes" in out


def test_diff_compares_two_saved_reports(
    sample_report: ScanReport, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = write_report(sample_report, tmp_path / "old.json")
    sample_report.hosts[0].ports[1] = PortResult(23, PortState.CLOSED, "conn-refused", "telnet")
    sample_report.findings = audit(sample_report.hosts, now=sample_report.started_at)
    new = write_report(sample_report, tmp_path / "new.json")

    code, out, _ = run(["--diff", str(old), str(new), "--fail-on", "high"], capsys)
    assert code == EXIT_OK  # telnet was switched off: something was fixed, nothing is new
    assert "- closed web.internal:23 telnet" in out
    assert "- resolved web.internal:23 HIGH Cleartext remote shell reachable" in out
    assert "1 port closed · 1 finding resolved" in out

    code, out, _ = run(["--diff", str(new), str(old), "--fail-on", "high"], capsys)
    assert code == EXIT_FINDINGS  # the other way round, telnet appears
    assert "+ opened web.internal:23 telnet" in out


def test_diff_shows_changed_banners_and_what_it_left_out(
    sample_report: ScanReport, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = write_report(sample_report, tmp_path / "old.json")
    sample_report.hosts[0].ports[0] = PortResult(
        22, PortState.OPEN, "syn-ack", "ssh", "SSH-2.0-OpenSSH_10.0"
    )
    sample_report.hosts.pop()  # 10.0.0.6 was not scanned this time
    new = write_report(sample_report, tmp_path / "new.json")

    code, out, _ = run(["--diff", str(old), str(new)], capsys)
    assert code == EXIT_OK
    assert "~ changed web.internal:22 ssh · SSH-2.0-OpenSSH_9.9 → ssh · SSH-2.0-OpenSSH_10.0" in out
    assert "not compared, since only one of the scans probed them: 1 host" in out


def test_diff_with_a_scan_without_banners_only_compares_open_ports(
    sample_report: ScanReport, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = write_report(sample_report, tmp_path / "old.json")
    sample_report.options["banners"] = False
    sample_report.hosts[0].ports[0] = PortResult(22, PortState.OPEN, "syn-ack", "ssh")
    new = write_report(sample_report, tmp_path / "new.json")

    code, out, _ = run(["--diff", str(old), str(new)], capsys)
    assert code == EXIT_OK
    assert "no changes" in out  # the missing SSH banner is not reported as a change
    assert "only opened and closed ports were compared" in out


def test_diff_rejects_files_that_are_not_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    notes = tmp_path / "notes.json"
    notes.write_text("{}", encoding="utf-8")
    code, out, err = run(["--diff", str(notes), str(notes)], capsys)
    assert code == EXIT_ERROR
    assert "is not a SiberRecon JSON report" in err
    assert out == ""


def test_unwritable_report_is_an_error(
    lab: Lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "missing-dir" / "r.json"
    code, _, err = run(["-p", str(lab.running["ssh"]), "-o", str(target), *FAST], capsys)
    assert code == EXIT_ERROR
    assert "cannot write" in err


def test_interrupt_exits_with_130(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupted(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Scanner, "scan", interrupted)
    code, _, err = run(["-p", "22"], capsys)
    assert code == EXIT_INTERRUPTED
    assert "interrupted" in err


def test_progress_bar_on_a_terminal(lab: Lab) -> None:
    buffer = io.StringIO()
    console = Console(file=buffer, force_terminal=True, width=120)
    code = main(["-p", str(lab.running["ssh"]), "--no-banners", *FAST], console=console)
    assert code == EXIT_OK
    assert "banners off" in buffer.getvalue()
    assert "1 open ports" in buffer.getvalue()
