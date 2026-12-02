from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from siberrecon import __version__
from siberrecon.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_INTERRUPTED, EXIT_OK, main
from siberrecon.lab import Lab
from siberrecon.scanner import Scanner

FAST = ["--timeout", "0.5"]


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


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


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["-p", "70000"], "out of range"),
        (["-t", "10.0.0.0/8"], "the limit is"),
        (["-t", "no-such-host.invalid"], "cannot resolve"),
        (["-o", "report.pdf"], "unsupported report format"),
    ],
)
def test_invalid_input_fails_before_scanning(
    argv: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(argv, capsys)
    assert code == EXIT_ERROR
    assert message in err
    assert out == ""  # nothing was scanned


@pytest.mark.parametrize("argv", [["--timeout", "0"], ["--timeout", "nan"], ["-w", "0"]])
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
