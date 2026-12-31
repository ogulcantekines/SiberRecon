"""Known vulnerabilities: the software versions that services announce, and their CVEs.

Many services name their software and its version before anyone logs in: an SSH version
line says ``OpenSSH_8.9p1``, an FTP greeting ``vsFTPd 2.3.4`` and a web server's Server
header ``Apache/2.4.29 (Ubuntu)``. This module reads those versions and compares them with
the versions that well-known CVEs affect.

The list is short on purpose: flaws in widely deployed servers that can be reached over the
network, each worth a finding of its own. It is not a vulnerability database, so a version
without findings may still have known CVEs. Matching goes by the version number alone;
nothing is sent to the service to confirm it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from siberrecon.models import PortResult, Severity

VersionKey = tuple[int, ...]

# A version number, unless sanitize() cut it short: "OpenSSL/1.0.1…" may have been 1.0.1t.
_VERSION = r"(\d[0-9A-Za-z.]*)(?![0-9A-Za-z.\u2026])"

PRODUCTS: dict[str, re.Pattern[str]] = {
    "OpenSSH": re.compile(rf"\bOpenSSH_{_VERSION}"),
    "vsftpd": re.compile(rf"\bvsFTPd {_VERSION}"),
    "ProFTPD": re.compile(rf"\bProFTPD {_VERSION}"),
    "Exim": re.compile(rf"\bExim {_VERSION}"),
    "Apache httpd": re.compile(rf"\bApache/{_VERSION}"),  # Tomcat says Apache-Coyote/1.1
    "nginx": re.compile(rf"\bnginx/{_VERSION}"),
    "OpenSSL": re.compile(rf"\bOpenSSL/{_VERSION}"),
}
"""How each product announces its version, keyed by the name findings use."""

# Distributions fix security flaws in their packages without changing the upstream
# version, so a version they built says less about which flaws it still has.
_DISTRIBUTION = re.compile(
    r"\b(AlmaLinux|Amazon|CentOS|Debian|Fedora|FreeBSD|Raspbian|Red Hat|Rocky|SUSE|Ubuntu)\b"
)

# One dot-separated part: a number, then possibly an OpenSSH patch level ("6p1") or a
# release letter ("1g"). Anything after that ("6rc2") ends the version number.
_VERSION_PART = re.compile(r"(\d+)(?:p(\d+)|([a-z]))?(.*)")


@dataclass(frozen=True, slots=True)
class Product:
    """Software that a service announced, with the version it announced."""

    name: str  # a key of PRODUCTS, e.g. "OpenSSH"
    version: str  # as announced, e.g. "8.9p1"
    distribution: str | None = None  # e.g. "Ubuntu", when the announcement names one

    def __str__(self) -> str:
        return f"{self.name} {self.version}"


def products(port: PortResult) -> list[Product]:
    """The software a port announced: in the Server header of a web service, else in its
    banner. A web service's banner is its status line plus that header, so it adds nothing."""
    text = port.http.server if port.http is not None else port.banner
    if not text:
        return []
    hint = _DISTRIBUTION.search(text)
    distribution = hint[1] if hint else None
    return [
        Product(name, match[1], distribution)
        for name, pattern in PRODUCTS.items()
        if (match := pattern.search(text))
    ]


def version_key(version: str) -> VersionKey | None:
    """A sortable form of a version number, or None when it does not start with one.

    The parts compare as numbers, so 1.20.1 is later than 1.9. Two suffixes count: the
    portable OpenSSH patch level (9.6p1 reads as 9.6.1) and a release letter (OpenSSL's
    1.0.1g reads as 1.0.1.7). Anything else ends the number, so 1.3.6rc2 reads as 1.3.6.
    Trailing zeros are dropped, which makes 2.4.0 equal to 2.4.
    """
    key: list[int] = []
    for part in version.split("."):
        match = _VERSION_PART.fullmatch(part)
        if match is None:
            break
        number, patch, letter, rest = match.groups()
        key.append(int(number))
        if rest:
            break
        if patch:
            key.append(int(patch))
        elif letter:
            key.append(ord(letter) - ord("a") + 1)
    if not key:
        return None
    while len(key) > 1 and key[-1] == 0:
        key.pop()
    return tuple(key)


@dataclass(frozen=True, slots=True)
class Vulnerability:
    """A well-known CVE and the versions of one product that it affects."""

    cve: str  # e.g. "CVE-2024-6387"
    product: str  # a key of PRODUCTS
    # Each range runs from the first affected version (empty: every earlier one) up to,
    # but not including, the first fixed one. Upstream base versions are enough: the
    # range up to 9.8 ends before OpenSSH 9.8p1 too, since 9.8p1 reads as 9.8.1.
    affected: tuple[tuple[str, str], ...]
    cvss: float  # CVSS v3.1 base score, from NVD unless noted
    title: str
    recommendation: str
    exploited: bool = False  # listed in CISA's Known Exploited Vulnerabilities catalogue

    @property
    def severity(self) -> Severity:
        """The CVSS v3.1 rating of the score: critical from 9.0, high from 7.0, medium from 4.0."""
        if self.cvss >= 9.0:
            return Severity.CRITICAL
        if self.cvss >= 7.0:
            return Severity.HIGH
        if self.cvss >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW if self.cvss > 0 else Severity.INFO

    @property
    def versions(self) -> str:
        """The affected versions as GitHub advisories write them: ``< 4.4 or >= 8.5, < 9.8``."""
        return " or ".join(
            f">= {start}, < {end}" if start else f"< {end}" for start, end in self.affected
        )

    def affects(self, product: Product) -> bool:
        key = version_key(product.version)
        if product.name != self.product or key is None:
            return False
        return any(
            (not start or _bound(start) <= key) and key < _bound(end)
            for start, end in self.affected
        )


def _bound(version: str) -> VersionKey:
    key = version_key(version)
    if key is None:
        raise ValueError(f"not a version number: {version!r}")
    return key


KNOWN_VULNERABILITIES: tuple[Vulnerability, ...] = (
    Vulnerability(
        "CVE-2024-6387",
        "OpenSSH",
        (("", "4.4"), ("8.5", "9.8")),
        8.1,
        "OpenSSH remote code execution (regreSSHion)",
        "Upgrade OpenSSH to 9.8p1 or later. Until then, LoginGraceTime 0 in sshd_config "
        "removes the race, at the cost of letting idle clients use up MaxStartups.",
    ),
    Vulnerability(
        "CVE-2018-15473",
        "OpenSSH",
        (("", "7.8"),),
        5.3,
        "OpenSSH user enumeration",
        "Upgrade OpenSSH to 7.8 or later, and limit who can reach SSH so that valid user "
        "names cannot be collected for password guessing.",
    ),
    Vulnerability(
        "CVE-2011-2523",
        "vsftpd",
        (("2.3.4", "2.3.5"),),
        9.8,
        "vsftpd 2.3.4 backdoor",
        "Install a current vsftpd from a trusted source. Only copies of 2.3.4 "
        "downloaded from 30 June to 3 July 2011 carried the backdoor, a shell on port 6200, "
        "so treat a host that ran one as compromised.",
    ),
    Vulnerability(
        "CVE-2015-3306",
        "ProFTPD",
        (("1.3.5", "1.3.5a"),),
        10.0,  # NVD has no score of its own for this one: 10.0 is CISA's
        "ProFTPD mod_copy file copy without login",
        "Upgrade ProFTPD to 1.3.5a or later, or unload mod_copy: its SITE CPFR and SITE CPTO "
        "commands let anyone, before logging in, copy files wherever the server can write.",
        exploited=True,
    ),
    Vulnerability(
        "CVE-2019-10149",
        "Exim",
        (("4.87", "4.92"),),
        9.8,
        "Exim remote command execution",
        "Upgrade Exim to 4.92 or later.",
        exploited=True,
    ),
    Vulnerability(
        "CVE-2021-41773",
        "Apache httpd",
        (("2.4.49", "2.4.50"),),
        9.8,
        "Apache httpd path traversal",
        "Upgrade Apache httpd to 2.4.51 or later, because the fix in 2.4.50 was incomplete, "
        "and keep Require all denied on the file system root. With CGI enabled, the "
        "traversal runs commands.",
        exploited=True,
    ),
    Vulnerability(
        "CVE-2021-42013",
        "Apache httpd",
        (("2.4.49", "2.4.51"),),
        9.8,
        "Apache httpd path traversal (incomplete fix of CVE-2021-41773)",
        "Upgrade Apache httpd to 2.4.51 or later, and keep Require all denied on the file "
        "system root. With CGI enabled, the traversal runs commands.",
        exploited=True,
    ),
    Vulnerability(
        "CVE-2022-22720",
        "Apache httpd",
        (("", "2.4.53"),),
        9.8,
        "Apache httpd HTTP request smuggling",
        "Upgrade Apache httpd to 2.4.53 or later.",
    ),
    Vulnerability(
        "CVE-2021-23017",
        "nginx",
        (("0.6.18", "1.20.1"),),
        7.7,
        "nginx resolver memory overwrite",
        "Upgrade nginx to 1.20.1, 1.21.0 or later. Only servers that use the resolver "
        "directive are exposed, to an attacker who can forge DNS answers.",
    ),
    Vulnerability(
        "CVE-2014-0160",
        "OpenSSL",
        (("1.0.1", "1.0.1g"),),
        7.5,
        "OpenSSL memory disclosure (Heartbleed)",
        "Upgrade OpenSSL to 1.0.1g or later, then replace the server's keys and "
        "certificates and revoke the old ones: Heartbleed can leak them.",
        exploited=True,
    ),
)


def known_vulnerabilities(port: PortResult) -> Iterator[tuple[Vulnerability, Product]]:
    """Each listed CVE that affects a version this port announced, with that product."""
    for product in products(port):
        for vulnerability in KNOWN_VULNERABILITIES:
            if vulnerability.affects(product):
                yield vulnerability, product
