<div align="center">

# SiberRecon

**Network reconnaissance and exposure audit for the command line.**

Concurrent TCP scanning, service fingerprinting, TLS inspection and prioritised security findings,<br>
with reports for both people and pipelines.

[![CI](https://github.com/ogulcantekines/SiberRecon/actions/workflows/ci.yml/badge.svg)](https://github.com/ogulcantekines/SiberRecon/actions/workflows/ci.yml)
[![CodeQL](https://github.com/ogulcantekines/SiberRecon/actions/workflows/codeql.yml/badge.svg)](https://github.com/ogulcantekines/SiberRecon/actions/workflows/codeql.yml)
![Python 3.11 – 3.15](https://img.shields.io/badge/python-3.11%20%E2%80%93%203.15-3776AB?logo=python&logoColor=white)
![mypy: strict](https://img.shields.io/badge/mypy-strict-2a6db2)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

<img src="docs/demo.svg" alt="SiberRecon scanning the built-in lab: a table of nine open ports with banners and TLS details, followed by twenty findings ordered from critical to info" width="880">

</div>

A port scanner tells you *what is open*. SiberRecon also tells you *what that means*. It
identifies the service behind each port, inspects TLS certificates, and turns the results
into findings with a severity and a concrete fix. You get them in the terminal and as JSON,
CSV, Markdown or a self-contained HTML report.

## Features

- **Flexible targets**: IPv4, IPv6, hostnames, CIDR ranges (`192.168.1.0/24`) and lists.
- **Flexible ports**: `22,80`, `8000-8100`, `-1024`, `-` for all 65,535, and presets such as `web`, `db` or `remote`.
- **Three port states with evidence**: open (`syn-ack`), closed (`conn-refused`) and filtered (`no-response`, `host-unreach`).
- **Service fingerprinting**: reads greetings (SSH, FTP, SMTP, MySQL, VNC, Telnet…) and sends safe, read-only probes (HTTP `HEAD`, Redis `PING`), so services are recognised on non-standard ports too.
- **TLS inspection**: protocol version, cipher, trust, subject, issuer and expiry of certificates, plus servers that still accept SSL 3.0, TLS 1.0, TLS 1.1 or insecure and weak cipher suites (NULL, anonymous, export grade, DES, RC4, 3DES), found with hand-built handshakes.
- **SSH audit**: reads the algorithms an SSH server offers before authentication and flags broken and deprecated ones (RC4, DES, MD5, 1024-bit key exchange, CBC, ssh-rsa), plus protocol 1 support.
- **HTTP security headers**: flags HTTPS without lasting HSTS and HTML pages without a Content-Security-Policy, anti-framing or `nosniff`, from the same request that identifies the server.
- **Known CVEs**: reads the versions that OpenSSH, Apache httpd, nginx, vsftpd, ProFTPD, Exim and OpenSSL announce and matches them against a curated list of well-known CVEs, such as regreSSHion and Heartbleed. It works offline and never sends an exploit.
- **Security audit**: 39 built-in checks, from *critical* (exposed Docker API, Redis without authentication) to *info* (version disclosure), each with a recommendation.
- **Reports**: JSON for automation, CSV for spreadsheets, Markdown for tickets and wikis, HTML for stakeholders.
- **Change detection**: compare a scan with an earlier JSON report (`--baseline`) or two reports with each other (`--diff`) to see which ports opened, closed or changed and which findings are new or resolved.
- **CI-friendly**: `--fail-on high` turns findings into a non-zero exit code. With a baseline, only new findings count.
- **No root needed**: a TCP connect scan built on the standard socket API, running on a bounded thread pool with constant memory.
- **Practice lab included**: `siberrecon-lab` starts mock vulnerable services on 127.0.0.1, so you can try everything without touching a real network.

## Quick start

Requires Python 3.11 or newer, on Linux, macOS or Windows.

```bash
pipx install git+https://github.com/ogulcantekines/SiberRecon.git
```

Or from a clone:

```bash
git clone https://github.com/ogulcantekines/SiberRecon.git
cd SiberRecon
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
```

Try it against the built-in lab. Nothing leaves your machine:

```bash
siberrecon-lab        # terminal 1: mock FTP, SSH, Telnet, Docker, MySQL, Redis, HTTP, HTTPS, legacy TLS
siberrecon -t 127.0.0.1 -p 2121,2222,2323,2375,3306,6379,8080,8443,9443 -o report.html   # terminal 2
```

## Usage

```bash
siberrecon                                      # common ports on this machine
siberrecon -t 192.168.1.0/24 -p web,remote      # sweep a subnet for web and remote access
siberrecon -t example.com -p 1-1024 -o report.html -o report.json
siberrecon -t 10.0.0.5 -p- --no-banners         # all 65,535 ports, reachability only
siberrecon -t staging.internal --fail-on high   # CI gate: exit 1 on high/critical findings
siberrecon --baseline last.json -o last.json    # what changed since last.json, then update it
siberrecon --diff monday.json friday.json       # compare two saved JSON reports
siberrecon --list-checks                        # print every audit check
```

| Option | Description | Default |
|---|---|---|
| `-t, --target SPEC` | IP, hostname or CIDR; comma-separated or repeated | `127.0.0.1` |
| `-p, --ports SPEC` | Ports, ranges and presets; `-` means all ports | `common` |
| `--timeout SEC` | Connect and read timeout | `1.0` |
| `-w, --workers N` | Concurrent connections (1–500) | `100` |
| `--no-banners` | Reachability only: no probes, banners or TLS inspection | off |
| `-a, --show-all` | Also list closed and filtered ports | off |
| `-o, --output FILE` | Write a report: `.json`, `.csv`, `.md`/`.txt`, `.html` (repeatable) | none |
| `--baseline FILE` | Compare the scan with an earlier JSON report and list what changed | none |
| `--diff OLD NEW` | Compare two JSON reports without scanning, then exit | |
| `--fail-on SEVERITY` | Exit with code 1 if a finding is at least this severe (with `--baseline` or `--diff`, only new findings count) | off |
| `--list-checks` | List the built-in audit checks and exit | |
| `--no-color` | Plain output (the `NO_COLOR` variable is honoured too) | off |

Exit codes: `0` success · `1` `--fail-on` threshold reached · `2` invalid input or a report
that could not be written · `130` interrupted with Ctrl+C.

### Port presets

| Preset | Ports | Services |
|---|---|---|
| `common` (default) | all 68 catalogue ports | every service below |
| `web` | 80, 443, 3000, 3128, 5000, 8000, 8008, 8080-8081, 8443, 8888, 9090, 9443 | http, https, http-alt, https-alt, http-dev, http-proxy, http-admin |
| `remote` | 22-23, 512-514, 3389, 5900, 5985-5986, 6000 | ssh, telnet, rexec, rlogin, rsh, rdp, vnc, winrm, winrm-https, x11 |
| `db` | 1433, 1521, 3306, 5432, 5984, 6379, 8086, 9042, 9200, 11211, 27017 | mssql, oracle, mysql, postgresql, couchdb, redis, influxdb, cassandra, elasticsearch, memcached, mongodb |
| `mail` | 25, 110, 143, 465, 587, 993, 995 | smtp, pop3, imap, smtps, submission, imaps, pop3s |
| `file` | 21, 139, 445, 548, 873, 2049 | ftp, netbios-ssn, smb, afp, rsync, nfs |
| `infra` | 53, 88, 111, 135, 389, 631, 636, 1723, 9100 | dns, kerberos, rpcbind, msrpc, ldap, ipp, ldaps, pptp, jetdirect |
| `devops` | 2375-2376, 2379, 5601, 6443, 8500, 10250 | docker, docker-tls, etcd, kibana, kubernetes-api, consul, kubelet |
| `messaging` | 1883, 5672, 8883, 9092, 15672 | mqtt, amqp, mqtt-tls, kafka, rabbitmq-mgmt |

Presets mix freely with numbers: `-p web,db,2222`.

### Audit checks

| Severity | Check | Finding | Triggered by |
|---|---|---|---|
| critical | `exposed-docker-api` | Docker Engine API exposed without TLS | docker reachable |
| critical | `redis-no-auth` | Redis accepts commands without authentication | Redis answers `PING` without credentials |
| high | `cleartext-remote-shell` | Cleartext remote shell reachable | telnet, rlogin, rsh, rexec |
| high | `exposed-database` | Database or cache reachable over the network | mysql, postgresql, mssql, oracle, mongodb, redis, memcached, elasticsearch, couchdb, cassandra, influxdb |
| high | `exposed-etcd` | etcd key-value store reachable | etcd |
| high | `exposed-kubelet` | Kubelet API reachable | kubelet |
| high | `exposed-vnc` | VNC remote desktop reachable | vnc |
| high | `exposed-x11` | X11 display server reachable | x11 |
| high | `ssh-protocol-1` | SSH protocol 1 is still supported | version line `SSH-1.x` |
| high | `tls-expired-cert` | TLS certificate has expired | certificate past its expiry date |
| high | `tls-insecure-cipher` | Insecure TLS cipher suite accepted | server picks a NULL, anonymous, export or DES suite |
| high | `tls-sslv3` | SSL 3.0 is still accepted | server answers an SSL 3.0 ClientHello in kind |
| medium | `cleartext-ftp` | FTP sends credentials in cleartext | ftp |
| medium | `cleartext-mqtt` | MQTT broker reachable without TLS | mqtt |
| medium | `exposed-nfs` | NFS file share reachable | nfs |
| medium | `exposed-rdp` | Remote Desktop (RDP) reachable | rdp |
| medium | `exposed-rpcbind` | RPC portmapper reachable | rpcbind |
| medium | `exposed-smb` | Windows file sharing (SMB/NetBIOS) reachable | smb, netbios-ssn |
| medium | `ssh-insecure-algorithm` | SSH server offers insecure algorithms | KEXINIT lists none, RC4, DES, MD5, 1024-bit key exchange or DSA |
| medium | `tls-deprecated-version` | Deprecated TLS 1.0 or 1.1 is still accepted | server answers a TLS 1.0 or 1.1 ClientHello in kind |
| medium | `tls-untrusted-cert` | TLS certificate is not trusted | self-signed, unknown CA or wrong hostname |
| medium | `tls-weak-cipher` | Weak TLS cipher suite accepted | server picks an RC4 or 3DES suite |
| medium | `weak-vpn-pptp` | PPTP VPN relies on broken cryptography | pptp |
| low | `cleartext-http` | Web service without TLS | plain HTTP without a redirect to HTTPS |
| low | `cleartext-ldap` | LDAP reachable without TLS | ldap |
| low | `http-security-headers` | HTTP security headers missing or weak | HTTPS without lasting HSTS, or an HTML page without CSP, anti-framing or nosniff |
| low | `ssh-weak-algorithm` | SSH server offers weak algorithms | KEXINIT lists CBC ciphers, SHA-1 group exchange, truncated SHA-1 MACs or ssh-rsa |
| low | `tls-expiring-cert` | TLS certificate expires soon | trusted certificate expiring within 30 days |
| info | `version-disclosure` | Server header discloses the software version | version number in `Server` / `X-Powered-By` |

Scanning `127.0.0.1` makes every local service "reachable", so for loopback targets the
exposure checks describe local reachability. SiberRecon prints a note when that applies.

### Known CVEs

When a banner or `Server` header names one of these products with its version, SiberRecon
compares the version with a short list of well-known CVEs that can be reached over the
network. The list ships with SiberRecon, so nothing is looked up online.

| Severity | Check | Finding | Affected versions |
|---|---|---|---|
| critical | `cve-2011-2523` | vsftpd 2.3.4 backdoor | vsftpd >= 2.3.4, < 2.3.5 |
| critical | `cve-2015-3306` | ProFTPD mod_copy file copy without login | ProFTPD >= 1.3.5, < 1.3.5a |
| critical | `cve-2019-10149` | Exim remote command execution | Exim >= 4.87, < 4.92 |
| critical | `cve-2021-41773` | Apache httpd path traversal | Apache httpd >= 2.4.49, < 2.4.50 |
| critical | `cve-2021-42013` | Apache httpd path traversal (incomplete fix of CVE-2021-41773) | Apache httpd >= 2.4.49, < 2.4.51 |
| critical | `cve-2022-22720` | Apache httpd HTTP request smuggling | Apache httpd < 2.4.53 |
| high | `cve-2014-0160` | OpenSSL memory disclosure (Heartbleed) | OpenSSL >= 1.0.1, < 1.0.1g |
| high | `cve-2021-23017` | nginx resolver memory overwrite | nginx >= 0.6.18, < 1.20.1 |
| high | `cve-2024-6387` | OpenSSH remote code execution (regreSSHion) | OpenSSH < 4.4 or >= 8.5, < 9.8 |
| medium | `cve-2018-15473` | OpenSSH user enumeration | OpenSSH < 7.8 |

The severity follows the CVSS v3.1 base score listed on NVD. Each finding gives the score,
says when CISA lists the CVE as exploited and names the version that fixed it. Two limits
apply:

- **No finding does not mean no CVEs.** The list holds a few famous flaws, not every CVE of these products.
- **Distributions backport fixes.** Debian, Ubuntu, Red Hat and others patch their packages without changing the upstream version, so `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` may already contain a fix. When the banner names a distribution, the finding says so: check the package version before you act on it.

## Reports

The file extension picks the format, and `-o` can be repeated to write several at once.

| Format | Best for | Notes |
|---|---|---|
| `.html` | Sharing with people | Self-contained page (no external assets), light and dark theme, printable |
| `.json` | Automation, diffing, dashboards | Full structured data: options, scanner host, ports, HTTP/TLS details, findings |
| `.csv` | Spreadsheets | One row per port, with the IDs of the checks it triggered |
| `.md` / `.txt` | Tickets, wikis, pull requests | Markdown tables that also read well as plain text |

<img src="docs/report.png" alt="HTML report: summary cards with severity counts, followed by a findings table with severity badges, locations and recommendations" width="880">

See the full [sample HTML report](docs/sample-report.html) and the matching
[JSON report](docs/sample-report.json). A port entry looks like this:

```json
{
  "port": 8443,
  "protocol": "tcp",
  "state": "open",
  "reason": "syn-ack",
  "service": "https-alt",
  "banner": "200 OK · nginx/1.14.0",
  "latency_ms": 0.26,
  "http": {
    "status": 200, "reason": "OK", "server": "nginx/1.14.0", "powered_by": null, "location": null,
    "content_type": "text/html", "hsts_max_age": 31536000, "csp": false,
    "frame_protection": true, "nosniff": true
  },
  "tls": {
    "version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "trusted": false,
    "verify_error": "self-signed certificate",
    "subject": null, "issuer": null, "not_after": null,
    "legacy_protocols": [], "insecure_ciphers": [], "weak_ciphers": [], "days_left": null
  },
  "ssh": null
}
```

## Comparing scans

A JSON report doubles as a baseline. Compare later scans with it to see what changed:

```bash
siberrecon -t 10.0.0.0/24 -o last.json                       # first run: save a baseline
siberrecon -t 10.0.0.0/24 --baseline last.json -o last.json  # later: compare, then update it
siberrecon --diff monday.json friday.json                    # compare two saved reports
```

The changes are printed after the usual results. In this example a development server on
port 9000 was left running since the baseline was saved:

```text
Changes
CHANGE      WHERE            WHAT
────────────────────────────────────────────────────────────────────────────────
+ opened    127.0.0.1:9000   http · 200 OK · SimpleHTTP/0.6 Python/3.14.10
+ finding   127.0.0.1:9000    LOW  Web service without TLS
+ finding   127.0.0.1:9000    INFO  Server header discloses the software version

Compared 2026-12-04 21:00 → 2026-12-05 21:00 · 1 port opened · 2 new findings
```

- **Ports** can be opened, closed or changed. A changed port answers with a different service or banner, after a version upgrade for example.
- **Findings** can be new or resolved.
- **Only what both scans probed is compared.** A narrower scan does not report the ports it skipped as closed, and the output notes what was left out. Hosts are matched by the name they were scanned as, so a server that moves to a new IP address keeps its history. If only one of the scans grabbed banners (the other used `--no-banners`), only opened and closed ports are compared.
- **Known issues do not fail the build.** With a baseline, `--fail-on` counts only new findings, so a nightly job fails when something new appears rather than every night.

## How it works

```mermaid
flowchart LR
    T["targets.py<br/>IP · hostname · CIDR"] --> S
    P["ports.py<br/>ranges · presets · catalogue"] --> S
    S["scanner.py<br/>bounded thread pool<br/>TCP connect"] <-->|open port| F["fingerprint.py<br/>greetings · probes · TLS · SSH"]
    S --> A["audit.py<br/>39 checks → findings"]
    V["cves.py<br/>versions · known CVEs"] --> A
    A --> C["cli.py<br/>rich tables · exit code"]
    A --> R["reporting.py<br/>JSON · CSV · MD · HTML"]
    R -->|JSON baseline| D["diff.py<br/>opened · closed · new findings"]
    D --> C
```

| Module | Responsibility |
|---|---|
| [`targets.py`](siberrecon/targets.py) | Parse and resolve targets; expand CIDR ranges with a safety limit |
| [`ports.py`](siberrecon/ports.py) | Port specification grammar, presets, service catalogue, service naming |
| [`scanner.py`](siberrecon/scanner.py) | TCP connect probes on a bounded `ThreadPoolExecutor` |
| [`fingerprint.py`](siberrecon/fingerprint.py) | Greetings, protocol probes, banner signatures, TLS inspection, sanitising |
| [`sshprobe.py`](siberrecon/sshprobe.py) | The algorithm lists an SSH server sends before authentication (KEXINIT), sorted into insecure and weak |
| [`tlsprobe.py`](siberrecon/tlsprobe.py) | Hand-built ClientHellos that find servers still accepting SSL 3.0, TLS 1.0, TLS 1.1 or weak cipher suites |
| [`audit.py`](siberrecon/audit.py) | Declarative checks that turn port results into findings |
| [`cves.py`](siberrecon/cves.py) | Product versions from banners and `Server` headers, matched against a curated list of known CVEs |
| [`reporting.py`](siberrecon/reporting.py) | JSON, CSV, Markdown and HTML writers |
| [`diff.py`](siberrecon/diff.py) | Compare two scans: opened, closed and changed ports, new and resolved findings |
| [`models.py`](siberrecon/models.py) | Dataclasses shared by every layer, with no I/O |
| [`cli.py`](siberrecon/cli.py) | Argument parsing, progress bar, tables, exit codes |
| [`lab.py`](siberrecon/lab.py) | Mock services for demos and integration tests |

### Design decisions

- **Connect scan instead of SYN scan.** Using the operating system's ordinary `connect()` means no root privileges, no raw sockets and nothing but portable standard-library APIs. The trade-off is that full handshakes are slower and show up in the target's logs, which is acceptable for an audit tool.
- **A refused connection means closed, on every platform.** Linux and macOS report a refused connection as soon as the RST arrives. Windows resends the SYN a few times first and gives up only after about two seconds, so with the default one-second timeout every closed port would look filtered. SiberRecon turns those retries off for its probe sockets with the `SIO_TCP_INITIAL_RTO` control code (Windows 10 1709 and later), called through `ctypes` because `socket.ioctl()` does not offer it. Go, libuv and the JDK do the same, but only for loopback connections; for a scanner the refusal is the answer, so every probe gets it.
- **Bounded, lazily fed thread pool.** At most `2 × workers` probes are queued at any time, so memory stays flat whether you scan one host or a /20 × 65,535 ports, and Ctrl+C only has to cancel a small queue. The worker limit (500) stays below common file-descriptor limits.
- **Listen first, then probe.** Many services (SSH, FTP, SMTP, MySQL) announce themselves, so SiberRecon waits briefly for a greeting before sending anything. Known HTTP ports are probed immediately to save that wait. Probes are read-only (`HEAD`, `PING`, `version`).
- **What a service says beats which port it is on.** A recognised protocol overrides the port's usual assignment (SSH on 2222 is SSH), except that a generic HTTP answer keeps a more specific catalogue name (2375 stays `docker`).
- **Legacy TLS is tested with hand-built handshakes.** Current OpenSSL builds refuse SSL 3.0, TLS 1.0, TLS 1.1 and suites such as RC4, 3DES or NULL, so asking the local `ssl` module would only report what the scanning machine allows. SiberRecon writes its own ClientHello, sends it over a plain socket and reads the first record of the answer. For each old version, only a ServerHello for exactly that version counts. For cipher suites, the hello offers nothing but insecure and weak ones; each suite the server picks is left out of the next offer until it refuses, so a server that accepts none costs a single connection. The handshake is never completed. The scanner's own `ssl` connections, which read certificates, set TLS 1.2 as their floor explicitly, because Python's default depends on how it was built.
- **SSH is judged by what the server announces.** Before any encryption starts, an SSH server lists the algorithms it supports in its KEXINIT. SiberRecon sends its version line, reads that list and hangs up without sending a KEXINIT of its own, so no key exchange starts and nothing is authenticated. In SSH the client's preference decides which algorithm is used, so an offered weak algorithm only matters with an old or misconfigured client. That is why these findings rank below their TLS counterparts.
- **Security headers are judged where they matter.** Browsers ignore HSTS on plain HTTP, so it is only expected over HTTPS, on redirects too. A Content-Security-Policy, anti-framing and `nosniff` protect pages, so they are only expected on successful HTML answers; a JSON API or an error page raises nothing. One finding per port lists everything that is missing.
- **Known CVEs are matched offline, by version.** The CVE list is a small table in the code, taken from NVD, so a scan looks nothing up and needs neither a network connection nor an API key. Matching goes by the announced version alone, because confirming a flaw would mean exploiting it. Each range runs from the first affected version to the first fixed one, as in GitHub advisories, and a portable OpenSSH release such as 9.8p1 sorts after 9.8, so one range covers both. A version cut short by the banner length limit is not read at all, since `OpenSSL/1.0.1…` might be 1.0.1t.
- **Remote data is hostile input.** Banners are stripped of terminal escape sequences and control characters before they reach the terminal. The HTML report escapes every value and ships a Content-Security-Policy that blocks scripts. CSV cells are protected against spreadsheet formula injection, and Markdown cells are escaped.
- **The JSON report is the contract between runs.** A comparison reads both sides through the JSON report structure, so a scan that just finished and a report saved weeks ago go through the same code.
- **Checks are data.** A check is a small declarative record plus, where needed, a rule function. Tests make sure check IDs are unique, every service in an exposure check appears in `--list-checks` and every CVE's version ranges can be read.
- **Thread safety is deliberate.** libc's `getservbyport()` returns static storage, so lookups from scanner threads are serialised with a lock and cached.

## Development

```bash
pip install -e ".[dev]"
pytest --cov                            # 387 tests; integration tests use real sockets against the lab
ruff check . && ruff format --check .   # lint (including bandit security rules) and formatting
mypy && mypy --platform win32           # strict type checking, Windows-only code included
python scripts/render_docs.py           # regenerate docs/demo.svg and the sample reports
```

CI runs linting and type checking, then the test suite on Linux with Python 3.11 – 3.15 and on
macOS and Windows with Python 3.11 and 3.15, for every push and pull request. The run fails if
the tests cover less than 95% of the code. CodeQL scans the Python code and the workflows for
security problems on every push and pull request and once a week. The GitHub Actions are pinned
to full commit SHAs, and Dependabot keeps them and the pinned development tools current.

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report a problem, set up a development copy
and get a change merged.

## Roadmap

- [ ] `asyncio` engine for very large scans
- [ ] UDP probes (DNS, SNMP, NTP)
- [x] Match identified product versions against known CVEs
- [x] Enumerate legacy TLS protocols and weak ciphers
- [x] Audit the algorithms SSH servers offer
- [x] Check HTTP security headers (HSTS, CSP, X-Frame-Options...)
- [x] Compare two JSON reports to show what changed between scans
- [ ] PyPI release and container image

## Project history

SiberRecon started in March 2026 as a single script that checked four ports one by one (v1.0).
v1.6 added command-line options, threading, banner grabbing and JSON/TXT reports. v2.0
rebuilt it as a typed, tested package with fingerprinting, TLS inspection, an audit engine
and CI. See the [changelog](CHANGELOG.md) for details.

## Security

To report a vulnerability in SiberRecon itself, please use GitHub's private reporting as
described in [SECURITY.md](SECURITY.md), not a public issue.

## Legal

Only scan systems you own or have explicit written permission to test. Unauthorised
scanning may be illegal where you live. SiberRecon is provided for education and authorised
security assessments, and its authors accept no liability for misuse.

## License

[MIT](LICENSE) © ogulcantekines
