"""Known vulnerabilities: the software versions that services announce, and their CVEs.

Many services name their software and its version before anyone logs in: an SSH version
line says ``OpenSSH_8.9p1``, an FTP greeting ``vsFTPd 2.3.4`` and a web server's Server
header ``Apache/2.4.29 (Ubuntu)``. This module reads those versions so that the audit can
compare them with the versions that well-known CVEs affect.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from siberrecon.models import PortResult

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
