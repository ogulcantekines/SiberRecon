from __future__ import annotations

import dataclasses
import socket
import ssl
import time

import pytest

from siberrecon import lab as lab_module
from siberrecon.lab import (
    DEFAULT_SERVICES,
    Lab,
    MockService,
    OldTLS,
    parse_client_hello,
    redis_responder,
    ssh_kexinit,
    ssh_responder,
)
from siberrecon.sshprobe import KexInit, parse_kexinit
from siberrecon.tlsprobe import (
    SSL3,
    TLS1_0,
    TLS1_1,
    TLS1_2,
    Alert,
    ServerHello,
    client_hello,
    parse_server_response,
)


def test_busy_port_is_skipped() -> None:
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        busy = blocker.getsockname()[1]
        with Lab([MockService("ssh", busy, "test", greeting=b"SSH-2.0-x\r\n")]) as lab:
            assert lab.running == {}
            assert "unavailable" in lab.skipped["ssh"]


def test_tls_services_need_openssl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lab_module.shutil, "which", lambda _name: None)
    https = next(service for service in DEFAULT_SERVICES if service.tls)
    with Lab([dataclasses.replace(https, port=0)]) as lab:
        assert lab.running == {}
        assert "openssl" in lab.skipped["https"]
        assert lab.certificate is None


@pytest.mark.usefixtures("permissive_ssl")
def test_tls_services_require_tls_1_2() -> None:
    # Old versions come only from OldTLS, so a real TLS service answers alike everywhere.
    lab = Lab([])
    try:
        context = lab._tls_context()
        if context is None:
            pytest.skip("openssl CLI not available to create a certificate")
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    finally:
        lab.stop()


def test_redis_responder() -> None:
    assert redis_responder(b"PING\r\n") == b"+PONG\r\n"
    assert redis_responder(b"GET key\r\n").startswith(b"-ERR")


def test_ssh_kexinit_is_read_back_by_the_scanner() -> None:
    packet = ssh_kexinit(("curve25519-sha256",), ("ssh-ed25519",), ("aes128-ctr",), ("hmac-md5",))
    length, padding = int.from_bytes(packet[:4], "big"), packet[4]
    assert len(packet) == 4 + length
    assert len(packet) % 8 == 0  # RFC 4253: a multiple of the cipher block size, at least 8
    assert padding >= 4
    assert parse_kexinit(packet[5 : 4 + length - padding]) == KexInit(
        kex=("curve25519-sha256",),
        host_keys=("ssh-ed25519",),
        ciphers=("aes128-ctr",),
        macs=("hmac-md5",),
        compression=("none",),
    )


def test_ssh_responder_answers_only_a_version_line() -> None:
    respond = ssh_responder(
        ("curve25519-sha256",), ("ssh-ed25519",), ("aes128-ctr",), ("hmac-sha2-256",)
    )
    assert respond(b"GET / HTTP/1.1\r\n\r\n") == b"Protocol mismatch.\r\n"
    assert respond(b"SSH-2.0-client\r\n")[5] == 20  # SSH_MSG_KEXINIT


def test_parse_client_hello() -> None:
    assert parse_client_hello(client_hello(TLS1_1, cipher_suites=[0x002F, 0x000A])) == (
        TLS1_1,
        (0x002F, 0x000A),
    )
    assert parse_client_hello(client_hello(SSL3, cipher_suites=[0x0005])) == (SSL3, (0x0005,))
    assert parse_client_hello(b"GET / HTTP/1.1\r\n" * 4) is None
    assert parse_client_hello(client_hello(TLS1_0)[:45]) is None  # cut before the suites
    assert parse_client_hello(client_hello(TLS1_0)[:50]) is None  # cut inside the suites


# An old server: TLS 1.0 to 1.2, AES preferred over 3DES.
OLD_SERVER = OldTLS(frozenset({TLS1_0, TLS1_1, TLS1_2}), (0x002F, 0x000A))


@pytest.mark.parametrize(
    ("version", "offered", "expected"),
    [
        (TLS1_2, [0x000A, 0x002F], ServerHello(TLS1_2, 0x002F)),  # the server's preference wins
        (TLS1_1, [0x000A], ServerHello(TLS1_1, 0x000A)),
        (0x0304, [0x002F], ServerHello(TLS1_2, 0x002F)),  # newest version both sides know
        (SSL3, [0x002F], Alert(2, 70)),  # protocol_version: no version in common
        (TLS1_2, [0x0005], Alert(2, 40)),  # handshake_failure: no suite in common
    ],
)
def test_old_tls_answers_like_an_old_server(
    version: int, offered: list[int], expected: ServerHello | Alert
) -> None:
    # The lab's server side and the scanner's parser are two independent implementations
    # of the same messages: they have to agree on the bytes.
    assert parse_server_response(OLD_SERVER.answer(version, offered)) == expected


def test_main_runs_until_interrupted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ephemeral = tuple(dataclasses.replace(s, port=0) for s in DEFAULT_SERVICES if not s.tls)
    monkeypatch.setattr(lab_module, "DEFAULT_SERVICES", ephemeral)

    def interrupt(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(time, "sleep", interrupt)
    assert lab_module.main([]) == 0
    out = capsys.readouterr().out
    assert "mock services" in out
    assert "siberrecon -t 127.0.0.1 -p" in out
    assert "Stopping lab." in out
