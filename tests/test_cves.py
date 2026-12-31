from __future__ import annotations

import re

import pytest

from siberrecon.cves import (
    KNOWN_VULNERABILITIES,
    PRODUCTS,
    Product,
    Vulnerability,
    known_vulnerabilities,
    products,
    version_key,
)
from siberrecon.fingerprint import sanitize
from siberrecon.models import HTTPInfo, PortResult, PortState, Severity


def greeting(banner: str | None) -> PortResult:
    return PortResult(21, PortState.OPEN, "syn-ack", "ftp", banner)


def web(server: str | None) -> PortResult:
    http = HTTPInfo(200, "OK", server=server)
    return PortResult(80, PortState.OPEN, "syn-ack", "http", http.summary, http=http)


@pytest.mark.parametrize(
    ("version", "key"),
    [
        ("7.4", (7, 4)),
        ("9.6p1", (9, 6, 1)),  # portable OpenSSH patch level
        ("1.0.1f", (1, 0, 1, 6)),  # OpenSSL release letter
        ("1.0.1p", (1, 0, 1, 16)),  # a letter p without a number is a letter too
        ("1.3.5a", (1, 3, 5, 1)),
        ("1.3.6rc2", (1, 3, 6)),  # other suffixes end the number
        ("2.4.0", (2, 4)),  # trailing zeros do not count
        ("10.0", (10,)),
        ("4.92.", (4, 92)),
        ("1.20.1", (1, 20, 1)),
        ("x1.0", None),
        ("", None),
    ],
)
def test_version_key(version: str, key: tuple[int, ...] | None) -> None:
    assert version_key(version) == key


def test_versions_sort_in_release_order() -> None:
    releases = ["0.6.18", "1.0.1", "1.0.1f", "1.0.1g", "1.0.2", "1.9", "1.20.0", "1.20.1"]
    releases += ["4.3p2", "4.4", "4.4p1", "9.8", "9.8p1", "9.10"]
    assert sorted(releases, key=lambda version: version_key(version) or ()) == releases


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (greeting("SSH-2.0-OpenSSH_7.4"), [Product("OpenSSH", "7.4")]),
        (
            greeting("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
            [Product("OpenSSH", "8.9p1", "Ubuntu")],
        ),
        (
            greeting("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"),
            [Product("OpenSSH", "9.2p1", "Debian")],
        ),
        (greeting("SSH-2.0-dropbear_2022.83"), []),
        (greeting("220 (vsFTPd 2.3.4)"), [Product("vsftpd", "2.3.4")]),
        (
            greeting("220 ProFTPD 1.3.5 Server (Debian) [::ffff:192.0.2.10]"),
            [Product("ProFTPD", "1.3.5", "Debian")],
        ),
        (greeting("220 ProFTPD Server (ProFTPD Default Installation) [192.0.2.10]"), []),
        (
            greeting("220 mail.example.com ESMTP Exim 4.89 Mon, 01 Jan 2024 10:00:00 +0000"),
            [Product("Exim", "4.89")],
        ),
        (greeting(None), []),
        (
            web("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"),
            [Product("Apache httpd", "2.4.41", "Ubuntu"), Product("OpenSSL", "1.1.1f", "Ubuntu")],
        ),
        (
            web("Apache/2.2.15 (CentOS) mod_ssl/2.2.15 OpenSSL/1.0.1e-fips"),
            [Product("Apache httpd", "2.2.15", "CentOS"), Product("OpenSSL", "1.0.1e", "CentOS")],
        ),
        (web("nginx/1.14.0"), [Product("nginx", "1.14.0")]),
        (web("Apache-Coyote/1.1"), []),  # Tomcat, not Apache httpd
        (web("Apache"), []),  # ServerTokens Prod hides the version
        (web(None), []),
    ],
)
def test_products_announced_by_a_port(port: PortResult, expected: list[Product]) -> None:
    assert products(port) == expected


def test_a_version_cut_short_is_not_read() -> None:
    # The banner limit cut "OpenSSL/1.0.1t" to "OpenSSL/1.0.1…", which is not 1.0.1.
    server = sanitize("Apache/2.2.15 (CentOS) OpenSSL/1.0.1t mod_wsgi/3.2", limit=37)
    assert server == "Apache/2.2.15 (CentOS) OpenSSL/1.0.1…"
    assert products(web(server)) == [Product("Apache httpd", "2.2.15", "CentOS")]


def test_product_names_its_version() -> None:
    assert str(Product("OpenSSH", "8.9p1", "Ubuntu")) == "OpenSSH 8.9p1"


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("OpenSSH", "4.3p2", {"CVE-2024-6387", "CVE-2018-15473"}),
        ("OpenSSH", "4.4p1", {"CVE-2018-15473"}),
        ("OpenSSH", "7.4", {"CVE-2018-15473"}),
        ("OpenSSH", "7.7p1", {"CVE-2018-15473"}),
        ("OpenSSH", "7.8p1", set()),
        ("OpenSSH", "8.4p1", set()),
        ("OpenSSH", "8.5p1", {"CVE-2024-6387"}),
        ("OpenSSH", "9.7p1", {"CVE-2024-6387"}),
        ("OpenSSH", "9.8p1", set()),
        ("OpenSSH", "9.8", set()),  # OpenBSD's own releases have no p suffix
        ("vsftpd", "2.3.3", set()),
        ("vsftpd", "2.3.4", {"CVE-2011-2523"}),
        ("vsftpd", "3.0.5", set()),
        ("ProFTPD", "1.3.5", {"CVE-2015-3306"}),
        ("ProFTPD", "1.3.5a", set()),
        ("Exim", "4.86", set()),
        ("Exim", "4.87", {"CVE-2019-10149"}),
        ("Exim", "4.91", {"CVE-2019-10149"}),
        ("Exim", "4.92", set()),
        ("Apache httpd", "2.4.29", {"CVE-2022-22720"}),
        ("Apache httpd", "2.4.49", {"CVE-2021-41773", "CVE-2021-42013", "CVE-2022-22720"}),
        ("Apache httpd", "2.4.50", {"CVE-2021-42013", "CVE-2022-22720"}),
        ("Apache httpd", "2.4.52", {"CVE-2022-22720"}),
        ("Apache httpd", "2.4.53", set()),
        ("nginx", "0.6.17", set()),
        ("nginx", "0.6.18", {"CVE-2021-23017"}),
        ("nginx", "1.20.0", {"CVE-2021-23017"}),
        ("nginx", "1.20.1", set()),
        ("nginx", "1.21.0", set()),
        ("OpenSSL", "1.0.0", set()),
        ("OpenSSL", "1.0.1", {"CVE-2014-0160"}),
        ("OpenSSL", "1.0.1f", {"CVE-2014-0160"}),
        ("OpenSSL", "1.0.1g", set()),
        ("OpenSSL", "1.0.2", set()),
    ],
)
def test_affected_versions(name: str, version: str, expected: set[str]) -> None:
    product = Product(name, version)
    assert {v.cve for v in KNOWN_VULNERABILITIES if v.affects(product)} == expected


def test_known_vulnerabilities_of_a_port() -> None:
    port = web("Apache/2.4.50 (Unix) OpenSSL/1.0.1g")
    assert [(v.cve, str(p)) for v, p in known_vulnerabilities(port)] == [
        ("CVE-2021-42013", "Apache httpd 2.4.50"),
        ("CVE-2022-22720", "Apache httpd 2.4.50"),
    ]
    assert list(known_vulnerabilities(greeting("220 (vsFTPd 3.0.5)"))) == []


def test_the_list_is_well_formed() -> None:
    cves = [v.cve for v in KNOWN_VULNERABILITIES]
    assert len(cves) == len(set(cves)), "each CVE once"
    for vulnerability in KNOWN_VULNERABILITIES:
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", vulnerability.cve)
        assert vulnerability.product in PRODUCTS
        assert 0 < vulnerability.cvss <= 10
        assert vulnerability.title
        assert vulnerability.recommendation
        assert vulnerability.affected
        for start, end in vulnerability.affected:
            upper = version_key(end)
            assert upper is not None
            if start:
                lower = version_key(start)
                assert lower is not None
                assert lower < upper


def vulnerability(
    cvss: float, affected: tuple[tuple[str, str], ...] = (("", "1.0"),)
) -> Vulnerability:
    return Vulnerability("CVE-2000-0001", "OpenSSH", affected, cvss, "title", "recommendation")


@pytest.mark.parametrize(
    ("cvss", "severity"),
    [
        (10.0, Severity.CRITICAL),
        (9.0, Severity.CRITICAL),
        (8.9, Severity.HIGH),
        (7.0, Severity.HIGH),
        (6.9, Severity.MEDIUM),
        (4.0, Severity.MEDIUM),
        (3.9, Severity.LOW),
        (0.1, Severity.LOW),
        (0.0, Severity.INFO),
    ],
)
def test_severity_follows_the_cvss_rating(cvss: float, severity: Severity) -> None:
    assert vulnerability(cvss).severity is severity


def test_affected_versions_are_described() -> None:
    by_cve = {v.cve: v for v in KNOWN_VULNERABILITIES}
    assert by_cve["CVE-2024-6387"].versions == "< 4.4 or >= 8.5, < 9.8"
    assert by_cve["CVE-2011-2523"].versions == ">= 2.3.4, < 2.3.5"


def test_a_range_needs_version_numbers() -> None:
    with pytest.raises(ValueError, match="not a version number: 'latest'"):
        vulnerability(5.0, (("", "latest"),)).affects(Product("OpenSSH", "9.9"))
    assert not vulnerability(5.0).affects(Product("OpenSSH", "unknown"))
    assert not vulnerability(5.0).affects(Product("nginx", "0.9"))
