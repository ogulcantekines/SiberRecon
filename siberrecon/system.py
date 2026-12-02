"""Context about the machine that runs the scan, recorded in report metadata."""

from __future__ import annotations

import platform
import socket

# TEST-NET-1 (RFC 5737): reserved for documentation and never routed on the internet.
_PROBE_ADDRESS = ("192.0.2.1", 9)


def scanner_context() -> dict[str, str]:
    """Describe the scanning host: where a scan was run from matters when reading it."""
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}".strip(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "local_ip": local_ip(),
    }


def local_ip() -> str:
    """Return the address of the interface used for outbound traffic.

    Connecting a UDP socket sends no packets; it only asks the kernel which
    source address it would pick. This is more reliable than resolving the
    hostname, which often yields 127.0.1.1 on Debian-based systems.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(_PROBE_ADDRESS)
            return str(sock.getsockname()[0])
    except OSError:  # no route, e.g. offline
        return "127.0.0.1"
