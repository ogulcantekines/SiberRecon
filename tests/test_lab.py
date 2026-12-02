from __future__ import annotations

import dataclasses
import socket
import time

import pytest

from siberrecon import lab as lab_module
from siberrecon.lab import DEFAULT_SERVICES, Lab, MockService, redis_responder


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
