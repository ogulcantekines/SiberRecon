from __future__ import annotations

import ipaddress

import pytest

from siberrecon.models import Target
from siberrecon.targets import TargetError, parse_targets, resolve


def addresses(targets: list[Target]) -> list[str]:
    return [target.address for target in targets]


def test_single_ipv4() -> None:
    assert parse_targets(["192.168.1.10"]) == [Target("192.168.1.10", "192.168.1.10")]


@pytest.mark.parametrize("spec", ["::1", "[::1]", "0:0:0:0:0:0:0:1"])
def test_ipv6_is_normalised(spec: str) -> None:
    assert parse_targets([spec]) == [Target("::1", "::1")]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),  # network and broadcast skipped
        ("10.0.0.7/32", ["10.0.0.7"]),
        ("10.0.0.0/31", ["10.0.0.0", "10.0.0.1"]),  # point-to-point link: both usable
        ("10.0.0.5/30", ["10.0.0.5", "10.0.0.6"]),  # host bits are tolerated
    ],
)
def test_cidr_expansion(spec: str, expected: list[str]) -> None:
    assert addresses(parse_targets([spec])) == expected


def test_lists_are_merged_and_deduplicated_in_order() -> None:
    targets = parse_targets(["10.0.0.2, 10.0.0.1,,", "10.0.0.2", "10.0.0.0/30"])
    assert addresses(targets) == ["10.0.0.2", "10.0.0.1"]


def test_hostnames_are_resolved() -> None:
    (target,) = parse_targets(["localhost"])
    assert target.host == "localhost"
    assert ipaddress.ip_address(target.address).is_loopback
    assert target.is_hostname
    assert target.label == f"localhost ({target.address})"


def test_unresolvable_hostname() -> None:
    # .invalid is reserved by RFC 6761 and guaranteed never to resolve
    with pytest.raises(TargetError, match="cannot resolve"):
        resolve("no-such-host.invalid")


@pytest.mark.parametrize(
    ("specs", "message"),
    [
        (["10.0.0.0/33"], "invalid network"),
        (["10.0.0.0/8"], "spans 16,777,216 addresses"),
        (["2001:db8::/64"], "the limit is"),
        ([" , "], "no targets"),
        ([], "no targets"),
    ],
)
def test_invalid_targets(specs: list[str], message: str) -> None:
    with pytest.raises(TargetError, match=message):
        parse_targets(specs)


def test_total_host_limit_applies_across_entries() -> None:
    with pytest.raises(TargetError, match="too many hosts"):
        parse_targets(["10.0.0.0/29", "10.0.1.0/29"], max_hosts=10)


def test_target_helpers() -> None:
    ip = Target("10.0.0.9", "10.0.0.9")
    assert not ip.is_hostname
    assert ip.label == "10.0.0.9"
    assert not ip.is_loopback
    assert Target("::1", "::1").is_loopback
    ordered = sorted(
        [Target("::1", "::1"), Target("10.0.0.10", "10.0.0.10"), ip], key=lambda t: t.sort_key
    )
    assert addresses(ordered) == ["10.0.0.9", "10.0.0.10", "::1"]
