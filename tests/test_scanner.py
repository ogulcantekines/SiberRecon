"""Integration tests: real sockets against the mock services of the lab."""

from __future__ import annotations

import errno
import os
import socket
import ssl
import sys
import time
from collections.abc import Callable

import pytest

from siberrecon import fingerprint as fingerprint_module
from siberrecon import scanner as scanner_module
from siberrecon.audit import audit
from siberrecon.lab import Lab, MockService, OldTLS
from siberrecon.models import HostResult, PortResult, PortState, Target
from siberrecon.tlsprobe import SSL3, TLS1_0, TLS1_2
from siberrecon.winsock import fail_fast_on_refusal

LOCALHOST = Target("127.0.0.1", "127.0.0.1")
TIMEOUT = 0.5
Register = Callable[..., None]  # the `catalogue` fixture


def probe(port: int, target: Target = LOCALHOST, **options: object) -> PortResult:
    return scanner_module.Scanner(timeout=TIMEOUT, **options).probe(target, port)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "service", "banner"),
    [
        ("ftp", "ftp", "220 (vsFTPd 2.3.4)"),
        ("ssh", "ssh", "SSH-2.0-OpenSSH_7.4"),
        ("telnet", "telnet", None),
        ("mysql", "mysql", "MySQL 5.5.62-log"),
        ("http", "http", "200 OK · Apache/2.4.29 (Ubuntu)"),
        ("docker", "http", "200 OK · Docker/20.10.7 (linux)"),  # unknown port: plain "http"
    ],
)
def test_lab_services_are_identified(lab: Lab, name: str, service: str, banner: str) -> None:
    result = probe(lab.running[name])
    assert result.state is PortState.OPEN
    assert result.reason == "syn-ack"
    assert result.service == service
    assert result.banner == banner
    assert result.latency_ms is not None


def test_closed_port(free_port: int) -> None:
    result = probe(free_port)
    assert result.state is PortState.CLOSED
    assert result.reason == "conn-refused"
    assert result.banner is None


def test_refusal_is_reported_long_before_the_timeout(free_port: int) -> None:
    started = time.perf_counter()
    result = scanner_module.Scanner(timeout=5).probe(LOCALHOST, free_port)
    assert result.state is PortState.CLOSED
    assert time.perf_counter() - started < 1  # Windows alone takes about 2 s to give up


def test_syn_retries_are_turned_off_on_windows_only() -> None:
    with socket.socket() as sock:
        assert fail_fast_on_refusal(sock) is (sys.platform == "win32")


def test_timeout_means_filtered(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_answer(self: socket.socket, address: object) -> None:
        raise TimeoutError

    monkeypatch.setattr(socket.socket, "connect", no_answer)
    result = probe(22)
    assert result.state is PortState.FILTERED
    assert result.reason == "no-response"
    assert result.service == "ssh"


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (errno.EHOSTUNREACH, "host-unreach"),
        (errno.ENETUNREACH, "net-unreach"),
        (errno.EACCES, "eacces"),
    ],
)
def test_network_errors_mean_filtered(
    monkeypatch: pytest.MonkeyPatch, code: int, reason: str
) -> None:
    def unreachable(self: socket.socket, address: object) -> None:
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(socket.socket, "connect", unreachable)
    result = probe(80)
    assert result.state is PortState.FILTERED
    assert result.reason == reason


def test_scan_covers_every_port_in_order(lab: Lab, free_port: int) -> None:
    ports = sorted([lab.running["ssh"], lab.running["ftp"], lab.running["mysql"], free_port])
    seen: list[int] = []
    # one worker means at most two jobs in flight, so the refill logic is exercised
    scanner = scanner_module.Scanner(timeout=TIMEOUT, workers=1)
    (host,) = scanner.scan([LOCALHOST], ports, on_result=lambda _t, r: seen.append(r.port))
    assert [result.port for result in host.ports] == ports
    assert sorted(seen) == ports
    assert host.is_up
    assert len(host.open_ports) == 3
    assert host.count(PortState.CLOSED) == 1


def test_no_banners_only_checks_reachability(lab: Lab) -> None:
    result = probe(lab.running["ssh"], grab_banners=False)
    assert result.state is PortState.OPEN
    assert result.banner is None


def test_fingerprint_errors_never_hide_an_open_port(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object) -> None:
        raise ValueError("unexpected bytes")

    monkeypatch.setattr(scanner_module, "fingerprint", broken)
    result = probe(lab.running["ssh"])
    assert result.state is PortState.OPEN
    assert result.banner is None


@pytest.mark.parametrize("options", [{"timeout": 0}, {"workers": 0}, {"workers": 10_000}])
def test_invalid_scanner_settings(options: dict[str, float]) -> None:
    with pytest.raises(ValueError, match="must be"):
        scanner_module.Scanner(**options)  # type: ignore[arg-type]


def test_redis_probe_detects_missing_authentication(lab: Lab, catalogue: Register) -> None:
    port = lab.running["redis"]
    catalogue(port, "redis")  # tell the scanner this port is Redis, as 6379 would be
    result = probe(port)
    assert result.service == "redis"
    assert result.banner == "+PONG"
    findings = audit([HostResult(LOCALHOST, [result])])
    assert {f.check_id for f in findings} == {"redis-no-auth", "exposed-database"}


def test_ssh_algorithms_of_the_lab_server(lab: Lab) -> None:
    result = probe(lab.running["ssh"])
    assert result.service == "ssh"
    assert result.banner == "SSH-2.0-OpenSSH_7.4"
    assert result.ssh is not None
    assert "curve25519-sha256" in result.ssh.kex
    assert result.ssh.insecure == ("diffie-hellman-group1-sha1 (kex)", "hmac-md5 (MAC)")
    assert result.ssh.weak == ("ssh-rsa (host key)", "aes128-cbc (cipher)", "3des-cbc (cipher)")
    assert result.details == (
        "SSH-2.0-OpenSSH_7.4 · 2 insecure SSH algorithms · 3 weak SSH algorithms"
    )
    findings = audit([HostResult(LOCALHOST, [result])])
    assert {f.check_id: f.detail for f in findings} == {
        "ssh-insecure-algorithm": "diffie-hellman-group1-sha1 (kex), hmac-md5 (MAC) offered",
        "ssh-weak-algorithm": "ssh-rsa (host key), aes128-cbc (cipher), 3des-cbc (cipher) offered",
        "cve-2018-15473": "OpenSSH 7.4; CVSS 5.3",
    }


def test_known_cves_of_the_lab_services(lab: Lab) -> None:
    def cves(name: str) -> dict[str, str]:
        result = probe(lab.running[name])
        findings = audit([HostResult(LOCALHOST, [result])])
        return {f.check_id: f.detail for f in findings if f.check_id.startswith("cve-")}

    assert cves("ftp") == {"cve-2011-2523": "vsftpd 2.3.4; CVSS 9.8"}
    assert cves("http") == {
        "cve-2022-22720": (
            "Apache httpd 2.4.29 from Ubuntu, which may have backported the fix; CVSS 9.8"
        )
    }
    assert cves("docker") == cves("mysql") == {}  # versions, but of no listed product


def test_security_headers_of_the_lab_web_services(lab: Lab, catalogue: Register) -> None:
    def detail(port: int) -> str | None:
        result = probe(port)
        found = audit([HostResult(LOCALHOST, [result])])
        return next((f.detail for f in found if f.check_id == "http-security-headers"), None)

    apache = lab.running["http"]
    catalogue(apache, "http-alt", http=True)
    assert detail(apache) == (
        "no Content-Security-Policy; no X-Frame-Options or frame-ancestors; "
        "no X-Content-Type-Options: nosniff"
    )
    docker = lab.running["docker"]
    catalogue(docker, "docker", http=True)
    assert detail(docker) is None  # a JSON API, not a page
    if "https" in lab.running:
        nginx = lab.running["https"]
        catalogue(nginx, "https-alt", tls=True, http=True)
        assert detail(nginx) == "no Content-Security-Policy"


def test_only_ssh_services_get_the_ssh_probe(lab: Lab) -> None:
    assert probe(lab.running["ftp"]).ssh is None


def test_https_with_self_signed_certificate(lab: Lab, catalogue: Register) -> None:
    if "https" not in lab.running:
        pytest.skip("openssl CLI not available to create a certificate")
    port = lab.running["https"]
    catalogue(port, "https-test", tls=True, http=True)
    for target in (LOCALHOST, Target("localhost", "127.0.0.1")):  # IP and hostname paths
        result = probe(port, target)
        assert result.service == "https-test"
        assert result.tls is not None
        assert not result.tls.trusted
        assert result.tls.version in {"TLSv1.2", "TLSv1.3"}
        error = result.tls.verify_error or ""
        assert "self" in error
        assert "signed" in error
        assert result.http is not None
        assert result.http.server == "nginx/1.14.0"  # the probe went through TLS
        # a real OpenSSL server refuses every legacy version and every weak suite
        assert result.tls.legacy_protocols == ()
        assert result.tls.insecure_ciphers == result.tls.weak_ciphers == ()


def test_server_that_still_accepts_legacy_tls(lab: Lab, catalogue: Register) -> None:
    if "legacy-tls" not in lab.running:
        pytest.skip("openssl CLI not available to create a certificate")
    port = lab.running["legacy-tls"]
    catalogue(port, "https-alt", tls=True, http=True)
    result = probe(port, Target("localhost", "127.0.0.1"))
    assert result.tls is not None
    assert result.tls.version in {"TLSv1.2", "TLSv1.3"}  # modern TLS still works
    assert result.tls.legacy_protocols == ("TLSv1.0", "TLSv1.1")  # SSLv3 refused
    assert result.tls.weak_ciphers == ("TLS_RSA_WITH_3DES_EDE_CBC_SHA",)
    assert result.tls.insecure_ciphers == ()
    assert result.details.endswith("legacy TLSv1.0, TLSv1.1 · 1 weak cipher suite")
    assert result.http is not None
    assert result.http.server == "Microsoft-IIS/8.5"
    findings = {f.check_id for f in audit([HostResult(LOCALHOST, [result])])}
    assert findings == {
        "tls-deprecated-version",
        "tls-weak-cipher",
        "tls-untrusted-cert",
        "http-security-headers",
        "version-disclosure",
    }


def test_server_that_only_speaks_legacy_tls(catalogue: Register) -> None:
    # No modern TLS at all: the local OpenSSL cannot talk to it, the hand-built hello can.
    old_tls = OldTLS(frozenset({SSL3, TLS1_0}), (0x002F,))  # TLS_RSA_WITH_AES_128_CBC_SHA
    old = MockService("old-tls", 0, "SSL 3.0 and TLS 1.0 only", old_tls=old_tls)
    with Lab([old]) as lab:
        port = lab.running["old-tls"]
        catalogue(port, "https-alt", tls=True, http=True)
        result = probe(port)
    assert result.state is PortState.OPEN
    assert result.tls is not None
    assert result.tls.version == "TLSv1.0"
    assert result.tls.legacy_protocols == ("SSLv3", "TLSv1.0")
    assert not result.tls.trusted
    assert result.tls.weak_ciphers == result.tls.insecure_ciphers == ()  # AES only
    findings = {f.check_id for f in audit([HostResult(LOCALHOST, [result])])}
    assert findings == {"tls-sslv3", "tls-deprecated-version"}


def test_server_that_only_offers_bad_cipher_suites(catalogue: Register) -> None:
    # TLS 1.2, but only an anonymous suite and RC4: the local OpenSSL refuses both.
    old_tls = OldTLS(frozenset({TLS1_2}), (0x0034, 0x0005))
    with Lab([MockService("bad-suites", 0, "anonymous AES and RC4", old_tls=old_tls)]) as lab:
        port = lab.running["bad-suites"]
        catalogue(port, "https-alt", tls=True, http=True)
        result = probe(port)
    assert result.tls is not None
    assert result.tls.version == "TLSv1.2"
    assert result.tls.legacy_protocols == ()
    assert result.tls.insecure_ciphers == ("TLS_DH_anon_WITH_AES_128_CBC_SHA",)
    assert result.tls.weak_ciphers == ("TLS_RSA_WITH_RC4_128_SHA",)
    findings = {f.check_id for f in audit([HostResult(LOCALHOST, [result])])}
    assert findings == {"tls-insecure-cipher", "tls-weak-cipher"}


def test_https_with_trusted_certificate(
    lab: Lab, catalogue: Register, monkeypatch: pytest.MonkeyPatch
) -> None:
    if lab.certificate is None:
        pytest.skip("openssl CLI not available to create a certificate")
    context = ssl.create_default_context(cafile=str(lab.certificate))
    context.check_hostname = False
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT  # the throwaway lab CA is minimal
    monkeypatch.setattr(fingerprint_module, "_verifying_context", lambda **_: context)
    port = lab.running["https"]
    catalogue(port, "https", tls=True, http=True)

    tls = probe(port).tls
    assert tls is not None
    assert tls.trusted
    assert tls.subject == "siberrecon.lab"
    assert tls.issuer == "siberrecon.lab"
    days = tls.days_left()
    assert days is not None
    assert 25 <= days <= 30
    assert tls.summary.startswith(f"{tls.version} · CN=siberrecon.lab · expires ")
    findings = audit([HostResult(LOCALHOST, [probe(port)])])
    assert [f.check_id for f in findings] == [
        "cve-2021-23017",  # nginx 1.14.0
        "http-security-headers",  # the lab's nginx sends everything but a CSP
        "tls-expiring-cert",
        "version-disclosure",
    ]


def test_tls_port_that_speaks_plaintext_falls_back(lab: Lab, catalogue: Register) -> None:
    port = lab.running["http"]
    catalogue(port, "https-alt", tls=True, http=True)
    result = probe(port)
    assert result.tls is None
    assert result.http is not None
    assert result.http.status == 200
    assert result.service == "https-alt"
