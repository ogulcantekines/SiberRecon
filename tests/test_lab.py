from __future__ import annotations

import dataclasses
import socket
import time

import pytest

from siberrecon import lab as lab_module
from siberrecon.lab import (
    DEFAULT_SERVICES,
    Lab,
    MockService,
    client_hello_version,
    legacy_tls_reply,
    redis_responder,
)
from siberrecon.tlsprobe import (
    SSL3,
    TLS1_0,
    TLS1_1,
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


def test_redis_responder() -> None:
    assert redis_responder(b"PING\r\n") == b"+PONG\r\n"
    assert redis_responder(b"GET key\r\n").startswith(b"-ERR")


def test_client_hello_version() -> None:
    assert client_hello_version(client_hello(TLS1_1)) == TLS1_1
    assert client_hello_version(client_hello(SSL3)) == SSL3
    assert client_hello_version(b"GET / HTTP/1.1\r\n") is None
    assert client_hello_version(client_hello(TLS1_0)[:10]) is None


def test_legacy_tls_reply_is_read_back_by_the_scanner() -> None:
    # Two independent implementations, the lab's server side and the scanner's parser,
    # have to agree on the bytes.
    accepted = frozenset({TLS1_0, TLS1_1})
    assert parse_server_response(legacy_tls_reply(TLS1_0, accepted)) == ServerHello(TLS1_0, 0x002F)
    assert parse_server_response(legacy_tls_reply(TLS1_1, accepted)) == ServerHello(TLS1_1, 0x002F)
    assert parse_server_response(legacy_tls_reply(SSL3, accepted)) == Alert(2, 70)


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
