# Security policy

## Supported versions

Security fixes go into the latest release only. Please check that a problem still occurs
with it before you report.

| Version | Supported |
| ------- | --------- |
| 2.3.x   | Yes       |
| < 2.3   | No        |

## Reporting a vulnerability

Please do not report security problems in public issues, discussions or pull requests.
Report them privately on GitHub instead: on the repository's Security tab, choose
[**Report a vulnerability**](https://github.com/ogulcantekines/SiberRecon/security/advisories/new).
Only you and the maintainer can see the report.

Please include:

- the SiberRecon version (`siberrecon --version`), your operating system and Python version;
- the command line or steps that reproduce the problem and, if a scanned service is
  involved, what it sent back;
- the impact: what an attacker can do with it.

You can expect a first answer within seven days. Once the problem is confirmed, a fix is
released as soon as possible together with a security advisory, which credits the reporter
unless they prefer otherwise.

## Scope

SiberRecon connects to services that may be hostile, so everything they send back is
untrusted input:

- Banners and headers become short, printable, single-line text before they are shown or
  stored, so they cannot inject escape sequences into the terminal.
- The HTML report escapes every value and ships a Content-Security-Policy that forbids
  scripts. CSV cells are guarded against spreadsheet formula injection, and Markdown cells
  are escaped.
- Every exchange has a deadline, and responses are read only up to a size limit.

A way around any of these, or a response that crashes the scanner, stalls it past its
timeouts or runs code, is a vulnerability, and reports of it are very welcome.

The following are intended and not vulnerabilities:

- The lab (`siberrecon-lab`) imitates insecure services on purpose. It listens on the
  loopback interface only.
- When a certificate fails verification, a second, non-verifying handshake is made only to
  describe the server. Nothing but the scanner's own probe is sent over it.
- The TLS probes offer legacy protocol versions and weak cipher suites in hand-built
  ClientHello messages, to find servers that still accept them. These handshakes are never
  completed.
