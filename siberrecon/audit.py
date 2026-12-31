"""Security audit: turn raw scan results into prioritised, actionable findings."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from siberrecon.cves import KNOWN_VULNERABILITIES, Product, Vulnerability, known_vulnerabilities
from siberrecon.models import Finding, HostResult, HTTPInfo, PortResult, Severity

EXPIRY_WARNING_DAYS = 30
# Mozilla's web security guidelines ask for at least six months of HSTS.
HSTS_MIN_MAX_AGE = 15_768_000


@dataclass(frozen=True, slots=True)
class Check:
    """A documented audit check: what it flags, how serious it is, and the fix."""

    id: str
    severity: Severity
    title: str
    recommendation: str


# --- exposure checks: services that should rarely be reachable from a network ---

_REMOTE_SHELL = Check(
    "cleartext-remote-shell",
    Severity.HIGH,
    "Cleartext remote shell reachable",
    "Disable Telnet and r-services; use SSH with key-based authentication.",
)
_SMB = Check(
    "exposed-smb",
    Severity.MEDIUM,
    "Windows file sharing (SMB/NetBIOS) reachable",
    "Restrict SMB to trusted networks, disable SMBv1 and require SMB signing.",
)
_DATABASE = Check(
    "exposed-database",
    Severity.HIGH,
    "Database or cache reachable over the network",
    "Bind the service to localhost or a private network, firewall the port "
    "and require authentication.",
)

EXPOSURE_CHECKS: dict[str, Check] = {
    **dict.fromkeys(("telnet", "rlogin", "rsh", "rexec"), _REMOTE_SHELL),
    **dict.fromkeys(("smb", "netbios-ssn"), _SMB),
    **dict.fromkeys(
        (
            "mysql",
            "postgresql",
            "mssql",
            "oracle",
            "mongodb",
            "redis",
            "memcached",
            "elasticsearch",
            "couchdb",
            "cassandra",
            "influxdb",
        ),
        _DATABASE,
    ),
    "ftp": Check(
        "cleartext-ftp",
        Severity.MEDIUM,
        "FTP sends credentials in cleartext",
        "Replace FTP with SFTP, or enforce FTPS and disable anonymous login.",
    ),
    "rdp": Check(
        "exposed-rdp",
        Severity.MEDIUM,
        "Remote Desktop (RDP) reachable",
        "Expose RDP only through a VPN or RD Gateway and require NLA and MFA.",
    ),
    "vnc": Check(
        "exposed-vnc",
        Severity.HIGH,
        "VNC remote desktop reachable",
        "Tunnel VNC through SSH or a VPN and require strong authentication.",
    ),
    "x11": Check(
        "exposed-x11",
        Severity.HIGH,
        "X11 display server reachable",
        "Start X with -nolisten tcp and use SSH X11 forwarding instead.",
    ),
    "docker": Check(
        "exposed-docker-api",
        Severity.CRITICAL,
        "Docker Engine API exposed without TLS",
        "Never publish the Docker API over plain TCP: anyone who reaches it controls "
        "the host. Use SSH or mutual TLS on port 2376.",
    ),
    "etcd": Check(
        "exposed-etcd",
        Severity.HIGH,
        "etcd key-value store reachable",
        "Require client-certificate authentication and limit access to control-plane nodes.",
    ),
    "kubelet": Check(
        "exposed-kubelet",
        Severity.HIGH,
        "Kubelet API reachable",
        "Disable anonymous auth, use webhook authorization and firewall port 10250.",
    ),
    "rpcbind": Check(
        "exposed-rpcbind",
        Severity.MEDIUM,
        "RPC portmapper reachable",
        "Block port 111 at the firewall; it reveals which RPC services run on the host.",
    ),
    "nfs": Check(
        "exposed-nfs",
        Severity.MEDIUM,
        "NFS file share reachable",
        "Restrict exports to known clients and firewall NFS from untrusted networks.",
    ),
    "pptp": Check(
        "weak-vpn-pptp",
        Severity.MEDIUM,
        "PPTP VPN relies on broken cryptography",
        "Migrate to WireGuard, IPsec/IKEv2 or OpenVPN.",
    ),
    "ldap": Check(
        "cleartext-ldap",
        Severity.LOW,
        "LDAP reachable without TLS",
        "Use LDAPS (636) or require StartTLS, and disable anonymous binds.",
    ),
    "mqtt": Check(
        "cleartext-mqtt",
        Severity.MEDIUM,
        "MQTT broker reachable without TLS",
        "Use MQTT over TLS (8883) and require client authentication.",
    ),
}

# --- content checks: based on what the service said, not just that it answered ---

REDIS_NO_AUTH = Check(
    "redis-no-auth",
    Severity.CRITICAL,
    "Redis accepts commands without authentication",
    "Set requirepass or ACL users, keep protected-mode on and bind Redis to localhost.",
)
CLEARTEXT_HTTP = Check(
    "cleartext-http",
    Severity.LOW,
    "Web service without TLS",
    "Serve the site over HTTPS and redirect plain HTTP to it, ideally with HSTS.",
)
SECURITY_HEADERS = Check(
    "http-security-headers",
    Severity.LOW,
    "HTTP security headers missing or weak",
    "Send Strict-Transport-Security with a max-age of a year on HTTPS, a "
    "Content-Security-Policy, X-Frame-Options: DENY (or a frame-ancestors directive) "
    "and X-Content-Type-Options: nosniff.",
)
VERSION_DISCLOSURE = Check(
    "version-disclosure",
    Severity.INFO,
    "Server header discloses the software version",
    "Hide version details (e.g. ServerTokens Prod, server_tokens off, expose_php = Off).",
)
TLS_EXPIRED = Check(
    "tls-expired-cert",
    Severity.HIGH,
    "TLS certificate has expired",
    "Renew the certificate and automate renewal (for example with ACME).",
)
TLS_UNTRUSTED = Check(
    "tls-untrusted-cert",
    Severity.MEDIUM,
    "TLS certificate is not trusted",
    "Use a certificate from a trusted CA that matches the hostname clients connect to.",
)
TLS_EXPIRING = Check(
    "tls-expiring-cert",
    Severity.LOW,
    "TLS certificate expires soon",
    "Renew the certificate before it expires and automate renewal.",
)
TLS_SSL3 = Check(
    "tls-sslv3",
    Severity.HIGH,
    "SSL 3.0 is still accepted",
    "Disable SSL 3.0: it is broken (POODLE) and prohibited by RFC 7568. "
    "Allow only TLS 1.2 and TLS 1.3.",
)
TLS_DEPRECATED = Check(
    "tls-deprecated-version",
    Severity.MEDIUM,
    "Deprecated TLS 1.0 or 1.1 is still accepted",
    "Disable TLS 1.0 and 1.1, which RFC 8996 deprecates, and allow only TLS 1.2 and TLS 1.3.",
)
TLS_INSECURE_CIPHER = Check(
    "tls-insecure-cipher",
    Severity.HIGH,
    "Insecure TLS cipher suite accepted",
    "Remove NULL, anonymous, export-grade and DES suites: they encrypt nothing, "
    "authenticate no one or are broken outright. Prefer ECDHE with AES-GCM or ChaCha20.",
)
SSH_PROTOCOL_1 = Check(
    "ssh-protocol-1",
    Severity.HIGH,
    "SSH protocol 1 is still supported",
    "Disable protocol 1 or upgrade the server: its design flaws allow session hijacking "
    "and decryption, and current OpenSSH releases no longer support it.",
)
SSH_INSECURE = Check(
    "ssh-insecure-algorithm",
    Severity.MEDIUM,
    "SSH server offers insecure algorithms",
    "Remove them from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in sshd_config. "
    "They protect nothing or can be broken, and an old client may still pick them.",
)
SSH_WEAK = Check(
    "ssh-weak-algorithm",
    Severity.LOW,
    "SSH server offers weak algorithms",
    "Remove CBC ciphers, SHA-1 group exchange, truncated SHA-1 MACs and ssh-rsa signatures "
    "from sshd_config; current OpenSSH defaults offer none of them.",
)
TLS_WEAK_CIPHER = Check(
    "tls-weak-cipher",
    Severity.MEDIUM,
    "Weak TLS cipher suite accepted",
    "Remove RC4 (prohibited by RFC 7465) and 3DES (64-bit blocks, Sweet32). "
    "Prefer ECDHE with AES-GCM or ChaCha20.",
)

_CONTENT_CHECKS: tuple[tuple[Check, str], ...] = (
    (REDIS_NO_AUTH, "Redis answers PING without credentials"),
    (TLS_SSL3, "server answers an SSL 3.0 ClientHello with an SSL 3.0 ServerHello"),
    (TLS_INSECURE_CIPHER, "server picks a NULL, anonymous, export or DES suite"),
    (TLS_WEAK_CIPHER, "server picks an RC4 or 3DES suite"),
    (SSH_PROTOCOL_1, "SSH version line SSH-1.x: protocol 1 is supported"),
    (SSH_INSECURE, "KEXINIT lists none, RC4, DES, MD5, 1024-bit key exchange or DSA"),
    (SSH_WEAK, "KEXINIT lists CBC ciphers, SHA-1 group exchange, truncated MACs or ssh-rsa"),
    (TLS_EXPIRED, "certificate is past its expiry date"),
    (TLS_DEPRECATED, "server answers a TLS 1.0 or 1.1 ClientHello in kind"),
    (TLS_UNTRUSTED, "certificate fails verification (self-signed, unknown CA, wrong host)"),
    (CLEARTEXT_HTTP, "web port answers plain HTTP without redirecting to HTTPS"),
    (
        SECURITY_HEADERS,
        "HTTPS without lasting HSTS, or an HTML page without CSP, anti-framing or nosniff",
    ),
    (TLS_EXPIRING, f"trusted certificate expires within {EXPIRY_WARNING_DAYS} days"),
    (VERSION_DISCLOSURE, "Server or X-Powered-By header contains a version number"),
)

# --- known CVEs: one check per vulnerability in the curated list of cves.py ---

CVE_CHECKS: dict[str, Check] = {
    vulnerability.cve: Check(
        vulnerability.cve.lower(),
        vulnerability.severity,
        f"{vulnerability.cve}: {vulnerability.title}",
        vulnerability.recommendation,
    )
    for vulnerability in KNOWN_VULNERABILITIES
}

Observation = tuple[Check, str]
Rule = Callable[[PortResult, datetime], Iterator[Observation]]


def audit(hosts: Iterable[HostResult], *, now: datetime | None = None) -> list[Finding]:
    """Run every rule against every open port; most severe findings first."""
    now = now or datetime.now(UTC)
    findings = [
        Finding(
            check_id=check.id,
            severity=check.severity,
            title=check.title,
            detail=detail,
            recommendation=check.recommendation,
            target=host.target,
            port=port.port,
            service=port.service,
        )
        for host in hosts
        for port in host.open_ports
        for rule in RULES
        for check, detail in rule(port, now)
    ]
    findings.sort(key=lambda f: (-f.severity.weight, f.target.sort_key, f.port, f.check_id))
    return findings


def all_checks() -> list[tuple[Check, str]]:
    """Every check with a short description of what triggers it, most severe first."""
    services: dict[str, list[str]] = {}
    checks: dict[str, Check] = {}
    for service, check in EXPOSURE_CHECKS.items():
        services.setdefault(check.id, []).append(service)
        checks[check.id] = check
    rows = [(checks[cid], "reachable: " + ", ".join(names)) for cid, names in services.items()]
    rows.extend(_CONTENT_CHECKS)
    rows.extend(
        (CVE_CHECKS[vulnerability.cve], f"{vulnerability.product} {vulnerability.versions}")
        for vulnerability in KNOWN_VULNERABILITIES
    )
    rows.sort(key=lambda row: (-row[0].severity.weight, row[0].id))
    return rows


def _check_exposure(port: PortResult, now: datetime) -> Iterator[Observation]:
    check = EXPOSURE_CHECKS.get(port.service)
    if check is not None:
        yield check, f"{port.service} answered on {port.port}/tcp"


def _check_redis_auth(port: PortResult, now: datetime) -> Iterator[Observation]:
    if port.service == "redis" and (port.banner or "").startswith("+PONG"):
        yield REDIS_NO_AUTH, "PING was answered with +PONG before any authentication"


def _check_http(port: PortResult, now: datetime) -> Iterator[Observation]:
    http = port.http
    if http is None:
        return
    if port.tls is None and port.service.startswith("http") and not _redirects_to_https(http):
        yield CLEARTEXT_HTTP, f"HTTP {http.status} served without encryption"
    disclosed = [
        header
        for header in (http.server, http.powered_by)
        if header and any(char.isdigit() for char in header)
    ]
    if disclosed:
        yield VERSION_DISCLOSURE, "; ".join(disclosed)


def _check_security_headers(port: PortResult, now: datetime) -> Iterator[Observation]:
    """Headers that tell browsers how to protect the site's users.

    HSTS only counts over HTTPS (browsers ignore it on plain HTTP), on any answer,
    redirects included. The other headers protect pages, so they are expected on
    successful HTML answers only; an API that returns JSON needs no anti-framing.
    """
    http = port.http
    if http is None:
        return
    problems: list[str] = []
    if port.tls is not None:
        if http.hsts_max_age is None:
            problems.append("no Strict-Transport-Security")
        elif http.hsts_max_age < HSTS_MIN_MAX_AGE:
            problems.append(
                f"Strict-Transport-Security max-age={http.hsts_max_age} (under six months)"
            )
    if 200 <= http.status < 300 and http.is_html:
        if not http.csp:
            problems.append("no Content-Security-Policy")
        if not http.frame_protection:
            problems.append("no X-Frame-Options or frame-ancestors")
        if not http.nosniff:
            problems.append("no X-Content-Type-Options: nosniff")
    if problems:
        yield SECURITY_HEADERS, "; ".join(problems)


def _check_tls(port: PortResult, now: datetime) -> Iterator[Observation]:
    tls = port.tls
    if tls is None:
        return
    if not tls.trusted:
        if tls.verify_error and "expired" in tls.verify_error.lower():
            yield TLS_EXPIRED, tls.verify_error
        elif tls.verify_error:
            yield TLS_UNTRUSTED, tls.verify_error
        return
    days = tls.days_left(now)
    if days is not None and tls.not_after is not None and days <= EXPIRY_WARNING_DAYS:
        yield TLS_EXPIRING, f"expires in {days} days ({tls.not_after:%Y-%m-%d})"


def _check_tls_versions(port: PortResult, now: datetime) -> Iterator[Observation]:
    legacy = port.tls.legacy_protocols if port.tls else ()
    if "SSLv3" in legacy:
        yield TLS_SSL3, "SSLv3 accepted"
    deprecated = [version for version in legacy if version != "SSLv3"]
    if deprecated:
        yield TLS_DEPRECATED, f"{', '.join(deprecated)} accepted"


def _check_tls_ciphers(port: PortResult, now: datetime) -> Iterator[Observation]:
    if port.tls is None:
        return
    if port.tls.insecure_ciphers:
        yield TLS_INSECURE_CIPHER, f"{', '.join(port.tls.insecure_ciphers)} accepted"
    if port.tls.weak_ciphers:
        yield TLS_WEAK_CIPHER, f"{', '.join(port.tls.weak_ciphers)} accepted"


def _check_ssh(port: PortResult, now: datetime) -> Iterator[Observation]:
    if port.service != "ssh":
        return
    version = (port.banner or "").split(" ")[0]  # e.g. "SSH-1.99-OpenSSH_3.9p1"
    if version.startswith("SSH-1."):
        yield SSH_PROTOCOL_1, f"server announces {version}"
    if port.ssh is not None:
        if port.ssh.insecure:
            yield SSH_INSECURE, f"{', '.join(port.ssh.insecure)} offered"
        if port.ssh.weak:
            yield SSH_WEAK, f"{', '.join(port.ssh.weak)} offered"


def _check_known_cves(port: PortResult, now: datetime) -> Iterator[Observation]:
    for vulnerability, product in known_vulnerabilities(port):
        yield CVE_CHECKS[vulnerability.cve], _cve_detail(vulnerability, product)


def _cve_detail(vulnerability: Vulnerability, product: Product) -> str:
    """``Apache httpd 2.4.29 from Ubuntu, which may have backported the fix; CVSS 9.8``"""
    announced = str(product)
    if product.distribution:
        announced += f" from {product.distribution}, which may have backported the fix"
    parts = [announced, f"CVSS {vulnerability.cvss:.1f}"]
    if vulnerability.exploited:
        parts.append("known to be exploited (CISA KEV)")
    return "; ".join(parts)


def _redirects_to_https(http: HTTPInfo) -> bool:
    return 300 <= http.status < 400 and (http.location or "").lower().startswith("https://")


RULES: tuple[Rule, ...] = (
    _check_exposure,
    _check_redis_auth,
    _check_http,
    _check_security_headers,
    _check_tls,
    _check_tls_versions,
    _check_tls_ciphers,
    _check_ssh,
    _check_known_cves,
)
