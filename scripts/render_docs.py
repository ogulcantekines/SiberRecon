"""Regenerate the documentation assets in docs/ from a live scan of the lab.

Usage (from anywhere, with the package installed):

    python scripts/render_docs.py

Starts the mock lab on its default ports, scans it, and writes:

- docs/demo.svg            terminal screenshot used at the top of the README
- docs/sample-report.html  the HTML report of that scan
- docs/sample-report.json  the JSON report of that scan

The scanner-host details in the sample reports are replaced with neutral
placeholders, so the committed files do not describe the machine that made them.
"""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

from rich.console import Console

from siberrecon import cli
from siberrecon.lab import LOOPBACK, Lab

ROOT = Path(__file__).resolve().parent.parent
PLACEHOLDER_SCANNER = {
    "hostname": "demo-host",
    "os": "Linux",
    "architecture": "x86_64",
    "python": "3.14",
    "local_ip": "192.0.2.10",  # TEST-NET-1, reserved for documentation
}


def main() -> int:
    os.chdir(ROOT)  # keeps the "report written to docs/..." lines relative
    Path("docs").mkdir(exist_ok=True)
    cli.scanner_context = lambda: dict(PLACEHOLDER_SCANNER)
    console = Console(
        record=True, file=io.StringIO(), width=108, color_system="truecolor", highlight=False
    )
    with Lab() as lab:
        if lab.skipped:
            print(f"some lab services did not start: {lab.skipped}", file=sys.stderr)
            return 1
        ports = ",".join(str(port) for port in sorted(lab.running.values()))
        argv = ["-t", LOOPBACK, "-p", ports]
        argv += ["-o", "docs/sample-report.html", "-o", "docs/sample-report.json"]
        cli.main(argv, console=console)
    console.save_svg("docs/demo.svg", title=f"siberrecon -t {LOOPBACK} -p {ports}")
    print("wrote docs/demo.svg, docs/sample-report.html, docs/sample-report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
