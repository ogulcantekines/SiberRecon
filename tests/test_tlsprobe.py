"""Hand-built TLS hellos: their bytes, the parsing of answers and real exchanges."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from siberrecon import tlsprobe
from siberrecon.lab import Lab
from siberrecon.models import Target
from siberrecon.tlsprobe import (
    LEGACY_CIPHER_SUITES,
    SSL3,
    TLS1_0,
    TLS1_1,
    Alert,
    ServerHello,
    client_hello,
    legacy_protocols,
    parse_server_response,
)

LOCALHOST = Target("127.0.0.1", "127.0.0.1")
RANDOM = bytes(range(32))


def server_hello_record(version: int, suite: int = 0x002F, session_id: bytes = b"") -> bytes:
    body = version.to_bytes(2, "big") + bytes(32) + bytes([len(session_id)]) + session_id
    body += suite.to_bytes(2, "big") + b"\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message


def cipher_suites(hello: bytes) -> list[int]:
    # record header (5), handshake header (4), version (2), random (32), empty session id (1)
    length = int.from_bytes(hello[44:46], "big")
    return [int.from_bytes(hello[i : i + 2], "big") for i in range(46, 46 + length, 2)]


def test_tls10_client_hello_layout() -> None:
    hello = client_hello(TLS1_0, server_name=b"example.com", random=RANDOM)
    assert hello[0] == 0x16  # handshake record
    assert hello[1:3] == b"\x03\x01"
    assert int.from_bytes(hello[3:5], "big") == len(hello) - 5
    assert hello[5] == 0x01  # ClientHello
    assert int.from_bytes(hello[6:9], "big") == len(hello) - 9
    assert hello[9:11] == b"\x03\x01"  # the version offered
    assert hello[11:43] == RANDOM
    assert hello[43] == 0  # no session id
    assert cipher_suites(hello) == list(LEGACY_CIPHER_SUITES)
    # server_name extension: type 0, list of one host_name entry
    assert b"\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.com" in hello


def test_tls11_hello_keeps_a_tls10_record_layer() -> None:
    hello = client_hello(TLS1_1, random=RANDOM)
    assert hello[1:3] == b"\x03\x01"
    assert hello[9:11] == b"\x03\x02"


def test_ssl3_hello_has_no_extensions() -> None:
    hello = client_hello(SSL3, server_name=b"example.com", random=RANDOM)
    assert hello[1:3] == b"\x03\x00"
    assert hello[9:11] == b"\x03\x00"
    assert b"example.com" not in hello
    assert hello.endswith(b"\x01\x00")  # ends with the compression methods: one, null


def test_client_random_is_fresh_and_32_bytes() -> None:
    first, second = client_hello(TLS1_0), client_hello(TLS1_0)
    assert first[11:43] != second[11:43]
    with pytest.raises(ValueError, match="32 bytes"):
        client_hello(TLS1_0, random=b"short")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (server_hello_record(TLS1_0), ServerHello(TLS1_0, 0x002F)),
        (server_hello_record(TLS1_1, 0xC014, bytes(32)), ServerHello(TLS1_1, 0xC014)),
        (b"\x15\x03\x01\x00\x02\x02\x46", Alert(2, 70)),  # fatal protocol_version
        (server_hello_record(TLS1_0)[:40], None),  # incomplete: keep reading
        (b"\x15\x03\x01\x00\x02\x02", None),  # incomplete alert
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", None),
        (b"\x16\x02\x00\x00\x10" + bytes(16), None),  # record version major must be 3
        (b"\x16\x03\x01\x00\x04\x0b\x00\x00\x00", None),  # a Certificate, not a ServerHello
        (server_hello_record(TLS1_0, session_id=bytes(64)), None),  # session ids are <= 32
        (server_hello_record(TLS1_0, session_id=bytes(16))[:60], None),  # cut before the suite
        (b"", None),
    ],
)
def test_parse_server_response(data: bytes, expected: ServerHello | Alert | None) -> None:
    assert parse_server_response(data) == expected


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (Target("example.com", "93.184.215.14"), b"example.com"),
        (Target("bücher.de", "10.0.0.1"), b"xn--bcher-kva.de"),
        (Target("10.0.0.1", "10.0.0.1"), None),  # RFC 6066: no IP addresses in SNI
        (Target("a" * 64 + ".example", "10.0.0.1"), None),  # DNS labels are <= 63 bytes
    ],
)
def test_server_name(target: Target, expected: bytes | None) -> None:
    assert tlsprobe._server_name(target) == expected


def test_only_the_exact_version_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = {
        SSL3: Alert(2, 40),
        TLS1_0: ServerHello(TLS1_0, 0x002F),
        TLS1_1: ServerHello(TLS1_0, 0x002F),  # asked for 1.1, got 1.0: that is no to 1.1
    }

    def fake_exchange(target: Target, port: int, hello: bytes, timeout: float) -> object:
        return answers[int.from_bytes(hello[9:11], "big")]

    monkeypatch.setattr(tlsprobe, "_exchange", fake_exchange)
    assert legacy_protocols(LOCALHOST, 443, 0.5) == ("TLSv1.0",)


def test_answer_split_across_packets() -> None:
    record = server_hello_record(TLS1_0)
    client, server = socket.socketpair()
    with client, server:

        def send_slowly() -> None:
            server.sendall(record[:7])
            time.sleep(0.05)
            server.sendall(record[7:])

        sender = threading.Thread(target=send_slowly)
        sender.start()
        assert tlsprobe._read_answer(client, timeout=2) == ServerHello(TLS1_0, 0x002F)
        sender.join()


def test_non_tls_answer_returns_without_waiting() -> None:
    client, server = socket.socketpair()
    with client, server:
        server.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")  # and the connection stays open
        started = time.monotonic()
        assert tlsprobe._read_answer(client, timeout=2) is None
        assert time.monotonic() - started < 1


def test_silent_or_truncated_answers_mean_no() -> None:
    client, server = socket.socketpair()
    with client, server:
        assert tlsprobe._read_answer(client, timeout=0) is None  # no time left at all
        assert tlsprobe._read_answer(client, timeout=0.1) is None  # silence until the timeout
        server.sendall(server_hello_record(TLS1_0)[:20])
        server.close()  # half a ServerHello, then the connection ends
        assert tlsprobe._read_answer(client, timeout=2) is None


def test_modern_tls_server_refuses_legacy_versions(lab: Lab) -> None:
    if "https" not in lab.running:
        pytest.skip("openssl CLI not available to create a certificate")
    port = lab.running["https"]
    answers = [
        tlsprobe._exchange(LOCALHOST, port, client_hello(version), 2) for version in (SSL3, TLS1_0)
    ]
    assert all(isinstance(answer, Alert) and answer.level == 2 for answer in answers)
    assert legacy_protocols(LOCALHOST, port, 2) == ()


@pytest.mark.parametrize("target", [LOCALHOST, Target("localhost", "127.0.0.1")])  # +/- SNI
def test_lab_service_that_accepts_legacy_versions(lab: Lab, target: Target) -> None:
    if "legacy-tls" not in lab.running:
        pytest.skip("openssl CLI not available to create a certificate")
    assert legacy_protocols(target, lab.running["legacy-tls"], 2) == ("TLSv1.0", "TLSv1.1")


def test_plaintext_and_closed_ports_accept_nothing(lab: Lab, free_port: int) -> None:
    assert legacy_protocols(LOCALHOST, lab.running["http"], 0.5) == ()
    assert legacy_protocols(LOCALHOST, free_port, 0.5) == ()
