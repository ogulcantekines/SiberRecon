from __future__ import annotations

import pytest

from siberrecon.ports import (
    CATALOGUE,
    PRESETS,
    SERVICES,
    PortSpecError,
    lookup,
    parse_ports,
    resolve_service,
    service_name,
)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("22", [22]),
        ("443,22,80", [22, 80, 443]),
        ("20-23", [20, 21, 22, 23]),
        ("22, 22 ,20-22", [20, 21, 22]),
        ("-3", [1, 2, 3]),
        ("65533-", [65533, 65534, 65535]),
    ],
)
def test_parse_ports(spec: str, expected: list[int]) -> None:
    assert parse_ports(spec) == expected


@pytest.mark.parametrize("spec", ["-", "all", "ALL", "1-65535"])
def test_every_port(spec: str) -> None:
    ports = parse_ports(spec)
    assert len(ports) == 65535
    assert ports[0] == 1
    assert ports[-1] == 65535


def test_presets_can_be_mixed_with_ports() -> None:
    ports = parse_ports("web,22")
    assert {80, 443, 8080, 22} <= set(ports)
    assert 3306 not in ports
    assert set(parse_ports("common")) == set(SERVICES)


def test_every_category_has_a_preset() -> None:
    categories = {service.category for service in CATALOGUE}
    assert categories <= set(PRESETS)
    assert next(iter(PRESETS)) == "common"


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("", "empty entry"),
        ("22,,80", "empty entry"),
        ("0", "out of range"),
        ("65536", "out of range"),
        ("http", "invalid port entry"),
        ("10-5", "start is greater than end"),
        ("1-2-3", "invalid port entry"),
        ("²", "invalid port entry"),  # str.isdigit() accepts it, int() does not
    ],
)
def test_invalid_specs(spec: str, message: str) -> None:
    with pytest.raises(PortSpecError, match=message):
        parse_ports(spec)


def test_catalogue_is_consistent() -> None:
    ports = [service.port for service in CATALOGUE]
    assert len(ports) == len(set(ports)), "duplicate port in the catalogue"
    assert all(1 <= port <= 65535 for port in ports)


def test_lookup_and_service_name() -> None:
    https = lookup(443)
    assert https is not None
    assert https.tls
    assert https.http
    assert lookup(1) is None
    assert service_name(22) == "ssh"
    assert isinstance(service_name(47_001), str)  # OS database or "unknown"


@pytest.mark.parametrize(
    ("port", "detected", "tls", "expected"),
    [
        (22, None, False, "ssh"),  # nothing detected: use the catalogue
        (2222, "ssh", False, "ssh"),  # banner beats an unknown port
        (80, "ssh", False, "ssh"),  # banner beats the usual assignment
        (2375, "http", False, "docker"),  # generic HTTP keeps the specific name
        (8080, "http", False, "http-alt"),
        (49_999, "http", True, "https"),  # unknown port speaking HTTP over TLS
        (49_999, "imap", True, "imaps"),
        (49_999, "ssh", True, "ssh"),
    ],
)
def test_resolve_service(port: int, detected: str | None, tls: bool, expected: str) -> None:
    assert resolve_service(port, detected, tls=tls) == expected
