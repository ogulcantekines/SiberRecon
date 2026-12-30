from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from siberrecon.audit import CVE_CHECKS, EXPOSURE_CHECKS, all_checks, audit
from siberrecon.cves import KNOWN_VULNERABILITIES
from siberrecon.models import (
    HostResult,
    HTTPInfo,
    PortResult,
    PortState,
    Severity,
    SSHInfo,
    Target,
    TLSInfo,
)

NOW = datetime(2026, 12, 2, tzinfo=UTC)
HOST = Target("10.0.0.5", "10.0.0.5")


def open_port(port: int, service: str, **extra: object) -> PortResult:
    return PortResult(port, PortState.OPEN, "syn-ack", service, **extra)  # type: ignore[arg-type]


def check_ids(*ports: PortResult) -> set[str]:
    return {finding.check_id for finding in audit([HostResult(HOST, list(ports))], now=NOW)}


@pytest.mark.parametrize(
    ("service", "check_id"),
    [
        ("telnet", "cleartext-remote-shell"),
        ("rlogin", "cleartext-remote-shell"),
        ("ftp", "cleartext-ftp"),
        ("smb", "exposed-smb"),
        ("mongodb", "exposed-database"),
        ("docker", "exposed-docker-api"),
        ("rdp", "exposed-rdp"),
    ],
)
def test_exposed_services(service: str, check_id: str) -> None:
    assert check_ids(open_port(1234, service)) == {check_id}


def test_harmless_services_and_closed_ports_produce_nothing() -> None:
    assert check_ids(open_port(22, "ssh", banner="SSH-2.0-OpenSSH_9.9")) == set()
    assert check_ids(PortResult(23, PortState.CLOSED, "conn-refused", "telnet")) == set()
    assert check_ids(PortResult(23, PortState.FILTERED, "no-response", "telnet")) == set()


def test_redis_without_authentication() -> None:
    assert check_ids(open_port(6379, "redis", banner="+PONG")) == {
        "redis-no-auth",
        "exposed-database",
    }
    assert check_ids(open_port(6379, "redis", banner="-NOAUTH Authentication required.")) == {
        "exposed-database"
    }


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (open_port(80, "http", http=HTTPInfo(200, "OK")), {"cleartext-http"}),
        (
            open_port(80, "http", http=HTTPInfo(301, location="https://example.com/")),
            set(),
        ),
        (open_port(80, "http", http=HTTPInfo(302, location="/login")), {"cleartext-http"}),
        (  # HTTPS without HSTS
            open_port(443, "https", http=HTTPInfo(200), tls=TLSInfo("TLSv1.3", trusted=True)),
            {"http-security-headers"},
        ),
        (
            open_port(8080, "http-alt", http=HTTPInfo(200, server="Apache/2.4.29 (Ubuntu)")),
            {"cleartext-http", "version-disclosure", "cve-2022-22720"},
        ),
        (open_port(8080, "http-alt", http=HTTPInfo(200, server="nginx")), {"cleartext-http"}),
        (
            open_port(2375, "docker", http=HTTPInfo(200, powered_by="Docker/24.0")),
            {"exposed-docker-api", "version-disclosure"},
        ),
    ],
)
def test_http_checks(port: PortResult, expected: set[str]) -> None:
    assert check_ids(port) == expected


HARDENED = {"csp": True, "frame_protection": True, "nosniff": True}
TRUSTED = TLSInfo("TLSv1.3", trusted=True)


@pytest.mark.parametrize(
    ("http", "tls", "detail"),
    [
        (  # a well-configured HTTPS page
            HTTPInfo(200, content_type="text/html", hsts_max_age=31_536_000, **HARDENED),
            TRUSTED,
            None,
        ),
        (
            HTTPInfo(200, content_type="text/html"),
            TRUSTED,
            "no Strict-Transport-Security; no Content-Security-Policy; "
            "no X-Frame-Options or frame-ancestors; no X-Content-Type-Options: nosniff",
        ),
        (  # HSTS is ignored on plain HTTP, so it is not expected there
            HTTPInfo(200, content_type="text/html", frame_protection=True, nosniff=True),
            None,
            "no Content-Security-Policy",
        ),
        (
            HTTPInfo(200, content_type="text/html", hsts_max_age=300, **HARDENED),
            TRUSTED,
            "Strict-Transport-Security max-age=300 (under six months)",
        ),
        (  # a redirect has no page to protect, but still needs HSTS
            HTTPInfo(301, location="https://example.com/login"),
            TRUSTED,
            "no Strict-Transport-Security",
        ),
        (HTTPInfo(200, content_type="application/json"), None, None),  # an API
        (HTTPInfo(404, content_type="text/html"), None, None),  # not a page worth judging
    ],
)
def test_security_headers(http: HTTPInfo, tls: TLSInfo | None, detail: str | None) -> None:
    port = open_port(443, "https", http=http, tls=tls)
    findings = audit([HostResult(HOST, [port])], now=NOW)
    found = [f.detail for f in findings if f.check_id == "http-security-headers"]
    assert found == ([] if detail is None else [detail])


@pytest.mark.parametrize(
    ("tls", "expected"),
    [
        (TLSInfo("TLSv1.3", verify_error="self-signed certificate"), {"tls-untrusted-cert"}),
        (TLSInfo("TLSv1.2", verify_error="certificate has expired"), {"tls-expired-cert"}),
        (
            TLSInfo("TLSv1.3", trusted=True, not_after=NOW + timedelta(days=10)),
            {"tls-expiring-cert"},
        ),
        (TLSInfo("TLSv1.3", trusted=True, not_after=NOW + timedelta(days=90)), set()),
        (TLSInfo("TLSv1.3", trusted=True), set()),
        (TLSInfo("TLSv1.3"), set()),  # not verified, no reason given: nothing to claim
    ],
)
def test_tls_checks(tls: TLSInfo, expected: set[str]) -> None:
    assert check_ids(open_port(443, "https", tls=tls)) == expected


@pytest.mark.parametrize(
    ("legacy", "expected"),
    [
        ((), set()),
        (("TLSv1.0",), {"tls-deprecated-version"}),
        (("TLSv1.0", "TLSv1.1"), {"tls-deprecated-version"}),
        (("SSLv3",), {"tls-sslv3"}),
        (("SSLv3", "TLSv1.0"), {"tls-sslv3", "tls-deprecated-version"}),
    ],
)
def test_legacy_tls_version_checks(legacy: tuple[str, ...], expected: set[str]) -> None:
    tls = TLSInfo("TLSv1.3", trusted=True, legacy_protocols=legacy)
    assert check_ids(open_port(443, "https", tls=tls)) == expected


@pytest.mark.parametrize(
    ("insecure", "weak", "expected"),
    [
        ((), (), set()),
        (("TLS_RSA_WITH_NULL_SHA",), (), {"tls-insecure-cipher"}),
        ((), ("TLS_RSA_WITH_RC4_128_SHA",), {"tls-weak-cipher"}),
        (
            ("TLS_RSA_EXPORT_WITH_RC4_40_MD5",),
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA",),
            {"tls-insecure-cipher", "tls-weak-cipher"},
        ),
    ],
)
def test_cipher_suite_checks(
    insecure: tuple[str, ...], weak: tuple[str, ...], expected: set[str]
) -> None:
    tls = TLSInfo("TLSv1.2", trusted=True, insecure_ciphers=insecure, weak_ciphers=weak)
    assert check_ids(open_port(443, "https", tls=tls)) == expected


def test_cipher_findings_name_the_suites() -> None:
    tls = TLSInfo(
        "TLSv1.2",
        trusted=True,
        insecure_ciphers=("TLS_DH_anon_WITH_AES_128_CBC_SHA",),
        weak_ciphers=("TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    )
    findings = audit([HostResult(HOST, [open_port(443, "https", tls=tls)])], now=NOW)
    assert [(f.check_id, f.detail) for f in findings] == [
        ("tls-insecure-cipher", "TLS_DH_anon_WITH_AES_128_CBC_SHA accepted"),
        ("tls-weak-cipher", "TLS_RSA_WITH_RC4_128_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA accepted"),
    ]
    assert tls.summary == "TLSv1.2 · 1 insecure cipher suite · 2 weak cipher suites"


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        (open_port(22, "ssh", banner="SSH-2.0-OpenSSH_9.9", ssh=SSHInfo()), set()),
        (  # a server this old is also open to known CVEs
            open_port(22, "ssh", banner="SSH-1.99-OpenSSH_3.9p1"),
            {"ssh-protocol-1", "cve-2024-6387", "cve-2018-15473"},
        ),
        (open_port(22, "ssh", banner="SSH-1.5-1.2.27"), {"ssh-protocol-1"}),
        (
            open_port(22, "ssh", ssh=SSHInfo(insecure=("arcfour (cipher)",))),
            {"ssh-insecure-algorithm"},
        ),
        (open_port(22, "ssh", ssh=SSHInfo(weak=("aes128-cbc (cipher)",))), {"ssh-weak-algorithm"}),
        (open_port(2222, "unknown", banner="SSH-1.5-x"), set()),  # not recognised as SSH
    ],
)
def test_ssh_checks(port: PortResult, expected: set[str]) -> None:
    assert check_ids(port) == expected


def test_ssh_protocol_1_names_the_version_line() -> None:
    port = open_port(22, "ssh", banner="SSH-1.99-OpenSSH_3.9p1 FreeBSD")
    findings = audit([HostResult(HOST, [port])], now=NOW)
    (finding,) = [f for f in findings if f.check_id == "ssh-protocol-1"]
    assert finding.detail == "server announces SSH-1.99-OpenSSH_3.9p1"
    assert finding.severity is Severity.HIGH


def test_legacy_tls_details_name_the_versions() -> None:
    tls = TLSInfo("TLSv1.0", legacy_protocols=("SSLv3", "TLSv1.0", "TLSv1.1"))
    findings = audit([HostResult(HOST, [open_port(443, "https", tls=tls)])], now=NOW)
    assert [(f.check_id, f.detail) for f in findings] == [
        ("tls-sslv3", "SSLv3 accepted"),
        ("tls-deprecated-version", "TLSv1.0, TLSv1.1 accepted"),
    ]
    assert tls.summary == "TLSv1.0 · certificate not verified · legacy SSLv3, TLSv1.0, TLSv1.1"


def test_findings_are_sorted_by_severity_then_address() -> None:
    hosts = [
        HostResult(Target("10.0.0.10", "10.0.0.10"), [open_port(23, "telnet")]),
        HostResult(Target("10.0.0.9", "10.0.0.9"), [open_port(23, "telnet")]),
        HostResult(HOST, [open_port(2375, "docker"), open_port(21, "ftp")]),
    ]
    findings = audit(hosts, now=NOW)
    assert [(f.severity, f.target.address) for f in findings] == [
        (Severity.CRITICAL, "10.0.0.5"),
        (Severity.HIGH, "10.0.0.9"),
        (Severity.HIGH, "10.0.0.10"),
        (Severity.MEDIUM, "10.0.0.5"),
    ]
    assert findings[0].recommendation
    assert findings[0].detail == "docker answered on 2375/tcp"


def test_check_catalogue() -> None:
    rows = all_checks()
    ids = [check.id for check, _ in rows]
    assert len(ids) == len(set(ids)), "check ids must be unique"
    weights = [check.severity.weight for check, _ in rows]
    assert weights == sorted(weights, reverse=True)
    triggers = " ".join(trigger for _, trigger in rows)
    assert all(service in triggers for service in EXPOSURE_CHECKS)
    assert {vulnerability.cve.lower() for vulnerability in KNOWN_VULNERABILITIES} <= set(ids)
    assert dict(rows)[CVE_CHECKS["CVE-2024-6387"]] == "OpenSSH < 4.4 or >= 8.5, < 9.8"


@pytest.mark.parametrize(
    ("server", "expected"),
    [
        (
            "Apache/2.4.49 (Ubuntu) OpenSSL/1.0.1f",
            [
                (
                    "cve-2021-41773",
                    Severity.CRITICAL,
                    "Apache httpd 2.4.49 from Ubuntu, which may have backported the fix; "
                    "CVSS 9.8; known to be exploited (CISA KEV)",
                ),
                (
                    "cve-2021-42013",
                    Severity.CRITICAL,
                    "Apache httpd 2.4.49 from Ubuntu, which may have backported the fix; "
                    "CVSS 9.8; known to be exploited (CISA KEV)",
                ),
                (
                    "cve-2022-22720",
                    Severity.CRITICAL,
                    "Apache httpd 2.4.49 from Ubuntu, which may have backported the fix; CVSS 9.8",
                ),
                (
                    "cve-2014-0160",
                    Severity.HIGH,
                    "OpenSSL 1.0.1f from Ubuntu, which may have backported the fix; "
                    "CVSS 7.5; known to be exploited (CISA KEV)",
                ),
            ],
        ),
        ("nginx/1.20.0", [("cve-2021-23017", Severity.HIGH, "nginx 1.20.0; CVSS 7.7")]),
        ("nginx/1.20.1", []),
        ("Apache/2.4.62 (Debian)", []),
    ],
)
def test_known_cves(server: str, expected: list[tuple[str, Severity, str]]) -> None:
    port = open_port(443, "https", http=HTTPInfo(200, server=server), tls=TRUSTED)
    findings = audit([HostResult(HOST, [port])], now=NOW)
    found = [(f.check_id, f.severity, f.detail) for f in findings if f.check_id.startswith("cve-")]
    assert found == expected


def test_cve_findings_name_the_cve_and_the_fix() -> None:
    port = open_port(21, "ftp", banner="220 (vsFTPd 2.3.4)")
    findings = audit([HostResult(HOST, [port])], now=NOW)
    assert [(f.check_id, f.severity) for f in findings] == [
        ("cve-2011-2523", Severity.CRITICAL),
        ("cleartext-ftp", Severity.MEDIUM),
    ]
    assert findings[0].title == "CVE-2011-2523: vsftpd 2.3.4 backdoor"
    assert findings[0].detail == "vsftpd 2.3.4; CVSS 9.8"
    assert findings[0].recommendation.startswith("Install a current vsftpd")


def test_severity_weight_order() -> None:
    assert [s.weight for s in Severity] == [5, 4, 3, 2, 1]
