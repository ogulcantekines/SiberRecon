from __future__ import annotations

import pytest

from siberrecon.cves import Product, products, version_key
from siberrecon.fingerprint import sanitize
from siberrecon.models import HTTPInfo, PortResult, PortState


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
