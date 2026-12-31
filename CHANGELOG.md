# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Known CVEs. When a banner or `Server` header names OpenSSH, Apache httpd, nginx, vsftpd,
  ProFTPD, Exim or OpenSSL with a version, the audit compares it with a curated list of ten
  well-known CVEs, among them regreSSHion (CVE-2024-6387), Heartbleed (CVE-2014-0160) and
  the vsftpd 2.3.4 backdoor (CVE-2011-2523). Each CVE is a check of its own, with the
  severity of its CVSS v3.1 score. A finding gives the score and the fixed version, says
  when CISA lists the CVE as exploited, and warns when the version comes from a
  distribution, which may have backported the fix. Matching is offline and goes by the
  version alone. `--list-checks` shows the CVE checks with the versions they affect.
- A security policy, `SECURITY.md`: how to report a vulnerability privately, which versions
  get fixes and what is in scope.
- A contributing guide, `CONTRIBUTING.md`, issue forms for bug reports and feature requests,
  and a pull request template. Choosing a new issue also offers a link to private
  vulnerability reporting.

### Changed

- CodeQL scans the Python code and the GitHub Actions workflows with its security-extended
  queries on every push and pull request, and once a week.
- CI pins every GitHub Action to a full commit SHA, so a moved or hijacked tag cannot change
  what runs. Dependabot updates the pins.
- The test run fails when coverage drops below 95%. It is 97% on Linux and macOS and 98% on
  Windows.

### Fixed

- The scanner's TLS connections and the lab's TLS services require TLS 1.2 explicitly.
  The floor used to come from how Python was built: Fedora's Python, for one, leaves it to
  the system's OpenSSL policy. Found by CodeQL. Older versions are still detected with the
  hand-built handshakes.

## [2.3.1] - 2026-12-23

### Changed

- CI also runs the test suite on macOS and Windows (Python 3.11 and 3.15) and type-checks the
  Windows-only code.

### Fixed

- Windows: closed ports were reported as filtered, and a host whose ports were all closed as
  down. Windows resends a refused SYN for about two seconds, longer than the default timeout;
  the scanner now turns those retries off for its probes (Windows 10 1709 and later).
- Windows: the lab no longer binds a port that another program is listening on. It skips that
  service, as it does on Linux and macOS.

## [2.3.0] - 2026-12-21

### Added

- SSH audit: every SSH service is asked for its KEXINIT, the algorithm lists it sends before
  authentication. Offered algorithms are sorted into insecure ones (none, RC4, DES, MD5 MACs,
  1024-bit key exchange, DSA host keys) and weak ones (CBC ciphers, SHA-1 group exchange,
  truncated SHA-1 MACs, ssh-rsa). The lists appear as `ssh` in the JSON report.
- HTTP security headers: the answer to the HEAD request is checked for HSTS over HTTPS (a
  max-age under six months counts as weak) and, on successful HTML answers, for a
  Content-Security-Policy, anti-framing (X-Frame-Options or frame-ancestors) and
  X-Content-Type-Options: nosniff. The headers appear in the `http` object of the JSON report.
- Checks `ssh-protocol-1` (high), `ssh-insecure-algorithm` (medium), `ssh-weak-algorithm`
  (low) and `http-security-headers` (low), 29 built-in checks in all.
- The lab's SSH service on port 2222 sends a KEXINIT, like an OpenSSH 7.4 server with legacy
  algorithms re-enabled, and its web services send realistic headers.

### Changed

- Each SSH port is probed over one more short connection.
- Comparing a scan with a baseline written by 2.2.0 or earlier lists the new SSH and HTTP
  header findings as new findings.

## [2.2.0] - 2026-12-16

### Added

- Legacy TLS detection: every TLS port is asked, with a hand-built ClientHello per version,
  whether it still accepts SSL 3.0, TLS 1.0 or TLS 1.1. This works although the local OpenSSL
  no longer speaks those versions. The accepted versions appear in the port details and as
  `tls.legacy_protocols` in the JSON report.
- Weak cipher suite detection: every TLS port is offered nothing but insecure suites (NULL,
  anonymous, export grade, DES) and weak ones (RC4, 3DES) until it refuses. The suites it picks
  appear as `tls.insecure_ciphers` and `tls.weak_ciphers` in the JSON report.
- Checks `tls-sslv3` (high), `tls-insecure-cipher` (high), `tls-deprecated-version` (medium)
  and `tls-weak-cipher` (medium), 25 built-in checks in all.
- Lab service `legacy-tls` on port 9443: an IIS look-alike that still accepts TLS 1.0, TLS 1.1
  and 3DES.

### Changed

- Each TLS port is probed over four more short connections, plus one for each weak cipher
  suite it accepts.
- Comparing a scan with a baseline written by 2.1.0 or earlier lists the new TLS findings as
  new findings.

## [2.1.0] - 2026-12-07

### Added

- `--baseline FILE` compares a scan with an earlier JSON report and lists the ports that
  opened, closed or changed and the findings that are new or resolved. Only hosts and
  ports that both scans probed are compared.
- `--diff OLD NEW` compares two saved JSON reports without scanning.
- With `--baseline` or `--diff`, `--fail-on` counts only new findings.

## [2.0.0] - 2026-12-02

A rebuild from a single script into a typed, tested Python package.

### Added

- Targets: IPv4, IPv6, hostnames, CIDR ranges and comma-separated or repeated `-t` options.
- Ports (`-p`): lists, ranges, open-ended ranges, `-`/`all` and the presets `common`, `web`,
  `remote`, `db`, `mail`, `file`, `infra`, `devops` and `messaging`.
- Three port states (open, closed, filtered), each with the evidence behind it.
- Service fingerprinting: greeting detection, read-only protocol probes (HTTP, Redis,
  Memcached), a MySQL handshake parser and banner signatures that recognise services on
  non-standard ports.
- TLS inspection: protocol version, cipher, certificate trust, subject, issuer and expiry.
- Audit engine with 21 checks from critical to info, listed by `--list-checks`.
- Reports in JSON, CSV, Markdown and self-contained HTML; `-o` can be repeated.
- `--fail-on SEVERITY` for CI pipelines, plus documented exit codes.
- `--workers`, `--show-all`, `--no-banners`, `--no-color` and `--version`.
- `siberrecon-lab`: mock vulnerable services on 127.0.0.1 for safe demos and tests.
- Packaging with `pyproject.toml` and the `siberrecon` and `siberrecon-lab` commands.
- Test suite (173 tests, including real-socket integration tests), Ruff, strict mypy,
  GitHub Actions CI on Python 3.11 – 3.15, and Dependabot.
- MIT `LICENSE` file.

### Changed

- A bounded thread pool replaces one thread per port, so memory no longer grows with scan size.
- Terminal output is rebuilt with `rich`: progress bar, tables and severity colours.
  `colorama` is no longer used.
- Details about the scanning machine (formerly "system metrics") now sit in the report
  metadata, labelled as the scanner host.
- `python main.py` is replaced by the `siberrecon` command (or `python -m siberrecon`).
- Python 3.11 or newer is required.

### Fixed

- Text reports listed the scanner's own hostname and IP address as the "Target".
- An unresolvable target reported every port as closed instead of failing with an error.
- Timeouts (filtered) and refused connections (closed) were both reported as closed.
- An HTTP request was sent to every port before listening, so TLS ports showed
  `400 Bad Request` and greeting-based services could be misidentified.
- The number of scanned ports was hard-coded as 18 in the output.

### Security

- Banners from remote services are sanitised before display, so terminal escape sequences
  cannot reach the terminal.
- HTML reports escape every value and include a Content-Security-Policy that blocks scripts.
  CSV reports neutralise spreadsheet formula injection.

## [1.6.0] - 2026-03-19

### Added

- Command-line options for the target (`-t`), report file (`-o`) and timeout (`--timeout`).
- Threaded scanning of 18 common ports.
- Banner grabbing on open ports.
- Coloured terminal output.
- JSON and TXT reports.

### Fixed

- The scan used a hard-coded placeholder instead of a real target address.

## [1.0.0] - 2026-03-19

### Added

- First release: local system information and a sequential TCP connect check of four ports.

[Unreleased]: https://github.com/ogulcantekines/SiberRecon/compare/v2.3.1...HEAD
[2.3.1]: https://github.com/ogulcantekines/SiberRecon/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/ogulcantekines/SiberRecon/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/ogulcantekines/SiberRecon/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/ogulcantekines/SiberRecon/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/ogulcantekines/SiberRecon/compare/v1.6.0...v2.0.0
[1.6.0]: https://github.com/ogulcantekines/SiberRecon/compare/v1.0.0...v1.6.0
[1.0.0]: https://github.com/ogulcantekines/SiberRecon/releases/tag/v1.0.0
