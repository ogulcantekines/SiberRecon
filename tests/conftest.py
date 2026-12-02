"""Shared fixtures: mock services on ephemeral loopback ports."""

from __future__ import annotations

import dataclasses
import socket
from collections.abc import Callable, Iterator

import pytest

from siberrecon.lab import DEFAULT_SERVICES, Lab
from siberrecon.ports import SERVICES, Service


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    """Every mock service from the lab, each on an ephemeral port picked by the OS."""
    with Lab(dataclasses.replace(service, port=0) for service in DEFAULT_SERVICES) as running:
        yield running


@pytest.fixture
def free_port() -> int:
    """A loopback port with nothing listening on it."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def catalogue(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Temporarily add a catalogue entry, e.g. to treat an ephemeral port as Redis."""

    def register(port: int, name: str, *, tls: bool = False, http: bool = False) -> None:
        monkeypatch.setitem(SERVICES, port, Service(port, name, "test", tls=tls, http=http))

    return register
