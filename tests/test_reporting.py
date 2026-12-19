from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from siberrecon.models import ScanReport
from siberrecon.reporting import (
    ReportError,
    csv_safe,
    md,
    partition_hosts,
    render_csv,
    render_html,
    render_json,
    render_markdown,
    renderer_for,
    to_dict,
    write_report,
)


def test_json_structure(sample_report: ScanReport) -> None:
    data = json.loads(render_json(sample_report))
    assert data["tool"]["name"] == "SiberRecon"
    assert data["summary"]["hosts"] == 2
    assert data["summary"]["hosts_up"] == 1
    assert data["summary"]["open_ports"] == 4
    assert data["summary"]["findings"]["high"] == 1  # telnet
    web, silent = data["hosts"]
    assert web["host"] == "web.internal"
    assert web["status"] == "up"
    assert web["port_states"] == {"open": 4, "closed": 1, "filtered": 1}
    assert [port["port"] for port in web["ports"]] == [22, 23, 80, 443]
    assert web["ports"][3]["tls"]["trusted"] is False
    assert web["ports"][3]["tls"]["legacy_protocols"] == []
    assert web["ports"][3]["http"]["hsts_max_age"] is None
    assert web["ports"][3]["http"]["csp"] is False
    assert web["ports"][0]["ssh"] is None  # an SSH banner, but its algorithms were not read
    assert web["ports"][3]["tls"]["insecure_ciphers"] == []
    assert web["ports"][3]["tls"]["weak_ciphers"] == []
    assert silent["status"] == "no-response"
    assert data["findings"][0]["severity"] == "high"
    assert data["scan"]["duration_seconds"] == 1.5


def test_all_ports_includes_closed_and_filtered(sample_report: ScanReport) -> None:
    web = to_dict(sample_report, all_ports=True)["hosts"][0]
    assert [port["state"] for port in web["ports"]][-2:] == ["closed", "filtered"]


def test_csv_neutralises_formula_injection(sample_report: ScanReport) -> None:
    rows = list(csv.DictReader(io.StringIO(render_csv(sample_report))))
    assert len(rows) == 4
    telnet = next(row for row in rows if row["port"] == "23")
    assert telnet["banner"] == '\'=HYPERLINK("http://x")'
    assert telnet["findings"] == "cleartext-remote-shell"
    https = next(row for row in rows if row["port"] == "443")
    assert https["tls_version"] == "TLSv1.3"
    assert https["tls_trusted"] == "no"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("=1+1", "'=1+1"), ("+PONG", "'+PONG"), ("@SUM(A1)", "'@SUM(A1)"), ("ok", "ok"), (22, 22)],
)
def test_csv_safe(value: object, expected: object) -> None:
    assert csv_safe(value) == expected


def test_markdown_escapes_table_breakers(sample_report: ScanReport) -> None:
    text = render_markdown(sample_report)
    assert "# SiberRecon scan report" in text
    assert "200 OK \\| pipe" in text
    assert "<script>" not in text
    assert "&lt;script&gt;" in text
    assert "**No response:** 10.0.0.6" in text
    assert md("a|b`c[d]") == "a\\|b\\`c\\[d\\]"


def test_html_escapes_untrusted_values(sample_report: ScanReport) -> None:
    page = render_html(sample_report)
    assert "<script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "Content-Security-Policy" in page
    assert "default-src 'none'" in page
    assert "web.internal (10.0.0.5)" in page
    assert "No response:" in page
    assert "Scanner local IP" in page


def test_html_without_findings(sample_report: ScanReport) -> None:
    sample_report.findings.clear()
    assert "No findings." in render_html(sample_report)
    assert "No findings." in render_markdown(sample_report)


@pytest.mark.parametrize("suffix", [".json", ".csv", ".md", ".txt", ".html", ".HTML"])
def test_write_report_picks_format_from_extension(
    sample_report: ScanReport, tmp_path: Path, suffix: str
) -> None:
    path = write_report(sample_report, tmp_path / f"report{suffix}")
    content = path.read_text(encoding="utf-8")
    assert content
    if suffix == ".json":
        json.loads(content)


@pytest.mark.parametrize("name", ["report.pdf", "report", "report.json.bak"])
def test_unsupported_formats(name: str) -> None:
    with pytest.raises(ReportError, match="unsupported report format"):
        renderer_for(Path(name))


def test_partition_hosts(sample_report: ScanReport) -> None:
    detailed, quiet, silent = partition_hosts(sample_report.hosts)
    assert [h.target.address for h in detailed] == ["10.0.0.5"]
    assert quiet == []
    assert [h.target.address for h in silent] == ["10.0.0.6"]
    detailed, _, silent = partition_hosts(sample_report.hosts, all_ports=True)
    assert len(detailed) == 2
    assert silent == []
