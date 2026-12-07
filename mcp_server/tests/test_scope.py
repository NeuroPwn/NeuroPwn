"""Offline tests for syntax parsing, ScopeChecker, port checks, DNS pinning, and timeouts."""

from __future__ import annotations

import ipaddress
import socket
import time
from ipaddress import IPv4Address, IPv6Address

import pytest

from mcp_server.core.errors import ErrorCode, InvalidTarget, PolicyDenied, ScopeDenied
from mcp_server.core.models import ScopeConfig
from mcp_server.core.scope_checker import (
    ScopeChecker,
    default_resolver,
    parse_target,
    parse_url,
    pin_ip,
)


def _make_scope(**overrides: object) -> ScopeConfig:
    base = {
        "schema_version": 1,
        "engagement_id": "lab-001",
        "allowed_targets": [
            "127.0.0.1",
            "10.10.0.0/24",
            "exact.example.com",
            "*.example.com",
            "public.lab.test",
            "2001:db8::/32",
            "::1",
        ],
        "excluded_targets": [
            "10.10.0.50",
            "blocked.example.com",
            "*.blocked.example.com",
        ],
        "allowed_ports": None,
        "allowed_tools": ["run_nmap"],
        "max_rate_rps": 5,
        "passive_first": False,
        "no_destructive_actions": True,
        "allow_private_ips": False,
    }
    base.update(overrides)
    return ScopeConfig.model_validate(base)


def _fake_resolver(mapping: dict[str, set[IPv4Address | IPv6Address]]):
    def _resolve(host: str) -> set[IPv4Address | IPv6Address]:
        return set(mapping.get(host, set()))

    return _resolve


# --- 1. Syntax validation (parse_target & parse_url) ---


@pytest.mark.parametrize(
    "bad_value",
    [
        None,
        123,
        "",
        "   ",
        "a" * 256,
        "bad host.com",
        "bad\nhost.com",
        "bad\thost.com",
        "bad\x00host.com",
        "bad\\host.com",
        "-oN",
        "-p80",
        "a;b",
        "$(id)",
        "host:80",
        "127.0.0.1:8080",
        "example.com/path",
        "http://example.com",
        "user@example.com",
        "café.example.com",
        "2130706433",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "127.1",
        "0x7f000001",
        "127.0.0.01",
        "-badlabel.example.com",
        "badlabel-.example.com",
        "10.10.0.0/24",  # CIDR rejected when allow_cidr=False
    ],
)
def test_parse_target_rejects_malformed_and_tricks(bad_value: object) -> None:
    with pytest.raises(InvalidTarget):
        parse_target(bad_value, allow_cidr=False)


def test_parse_target_normalizes_case_and_trailing_dot() -> None:
    parsed = parse_target("EXACT.EXAMPLE.COM.")
    assert parsed.kind == "hostname"
    assert parsed.host == "exact.example.com"
    assert parsed.normalized == "exact.example.com"
    assert parsed.is_ip is False


@pytest.mark.parametrize(
    ("raw_ip", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
        ("2001:0db8::0001", "2001:db8::1"),
        ("::ffff:10.10.0.5", "::ffff:10.10.0.5"),
    ],
)
def test_parse_target_accepts_canonical_ipv4_and_ipv6(raw_ip: str, expected: str) -> None:
    parsed = parse_target(raw_ip)
    assert parsed.kind == "ip"
    assert parsed.is_ip is True
    assert parsed.host == expected


def test_parse_target_cidr_mode() -> None:
    cidr = parse_target("10.10.0.0/24", allow_cidr=True)
    assert cidr.kind == "cidr"
    assert cidr.is_cidr is True
    assert cidr.normalized == "10.10.0.0/24"

    with pytest.raises(InvalidTarget):
        parse_target("127.1/8", allow_cidr=True)

    with pytest.raises(InvalidTarget):
        parse_target("10.10.0.0/abc", allow_cidr=True)


@pytest.mark.parametrize(
    "bad_url",
    [
        None,
        1234,
        "",
        "http://" + "a" * 2045,
        "ftp://exact.example.com/file",
        "file:///etc/passwd",
        "gopher://127.0.0.1:80/",
        "http://good@evil.com/",
        "http://evil@exact.example.com/",
        "http://exact.example.com:99999/",
        "http://exact.example.com:/path",
        "http:///path-only",
        "http://exact.example.com\\path",
        "-http://exact.example.com/",
        "http://exact.example.com/\nX-Header: 1",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://café.example.com/",
    ],
)
def test_parse_url_rejects_tricks_and_bad_schemes(bad_url: object) -> None:
    with pytest.raises(InvalidTarget):
        parse_url(bad_url)


def test_parse_url_valid_and_ipv6_default_ports() -> None:
    u1 = parse_url("HTTP://EXACT.EXAMPLE.COM./login#frag")
    assert u1.host == "exact.example.com"
    assert u1.port == 80
    assert u1.normalized == "http://exact.example.com/login"

    u2 = parse_url("https://exact.example.com/api?a=1")
    assert u2.port == 443

    u3 = parse_url("http://[::1]:8080/admin")
    assert u3.host == "::1"
    assert u3.port == 8080
    assert u3.is_ip is True


# --- 2. Scope decision semantics ---


def test_scope_exact_vs_wildcard_vs_apex_and_label_boundaries() -> None:
    scope = _make_scope(allowed_targets=["*.example.com"])
    resolver = _fake_resolver(
        {
            "sub.example.com": {IPv4Address("93.184.216.34")},
            "deep.sub.example.com": {IPv4Address("93.184.216.34")},
            "example.com": {IPv4Address("93.184.216.34")},
            "a.example.com.evil.com": {IPv4Address("93.184.216.34")},
            "evilexample.com": {IPv4Address("93.184.216.34")},
        }
    )
    checker = ScopeChecker(scope, resolver=resolver)

    d1 = checker.check(parse_target("sub.example.com"))
    assert d1.host == "sub.example.com"
    assert d1.ips == [IPv4Address("93.184.216.34")]

    d2 = checker.check(parse_target("deep.sub.example.com"))
    assert d2.host == "deep.sub.example.com"

    for out_host in ("example.com", "a.example.com.evil.com", "evilexample.com"):
        with pytest.raises(ScopeDenied) as exc:
            checker.check(parse_target(out_host))
        assert exc.value.code == ErrorCode.SCOPE_DENIED


def test_scope_excluded_wins_for_host_wildcard_and_ip() -> None:
    resolver = _fake_resolver(
        {
            "blocked.example.com": {IPv4Address("93.184.216.34")},
            "x.blocked.example.com": {IPv4Address("93.184.216.34")},
            "sub.example.com": {IPv4Address("10.10.0.50")},
        }
    )
    checker = ScopeChecker(_make_scope(), resolver=resolver)

    for target in ("blocked.example.com", "x.blocked.example.com", "10.10.0.50", "sub.example.com"):
        with pytest.raises(ScopeDenied) as exc:
            checker.check(parse_target(target))
        assert exc.value.code == ErrorCode.SCOPE_DENIED


def test_scope_direct_ip_and_ipv4_mapped_excluded_inside_allowed_cidr() -> None:
    checker = ScopeChecker(_make_scope())

    assert checker.check(parse_target("127.0.0.1")).ips == [IPv4Address("127.0.0.1")]
    assert checker.check(parse_target("10.10.0.12")).ips == [IPv4Address("10.10.0.12")]
    assert checker.check(parse_target("::1")).ips == [IPv6Address("::1")]
    assert checker.check(parse_target("2001:db8::5")).ips == [IPv6Address("2001:db8::5")]
    assert checker.check(parse_target("::ffff:10.10.0.12")).ips == [IPv4Address("10.10.0.12")]

    # Excluded IP 10.10.0.50 inside allowed 10.10.0.0/24 via IPv4-mapped IPv6
    with pytest.raises(ScopeDenied):
        checker.check(parse_target("::ffff:10.10.0.50"))

    # Direct IP not covered by allowed_targets even if public or allow_private_ips=True
    checker_priv = ScopeChecker(_make_scope(allow_private_ips=True))
    with pytest.raises(ScopeDenied):
        checker_priv.check(parse_target("192.168.1.5"))
    with pytest.raises(ScopeDenied):
        checker_priv.check(parse_target("8.8.8.8"))


def test_scope_cidr_allow_bigger_overlap_and_all_zeros() -> None:
    checker = ScopeChecker(_make_scope())

    d = checker.check(parse_target("10.10.0.64/26", allow_cidr=True))
    assert d.normalized == "10.10.0.64/26"

    # Overlaps excluded 10.10.0.50
    with pytest.raises(ScopeDenied):
        checker.check(parse_target("10.10.0.0/25", allow_cidr=True))

    # Bigger than allowed 10.10.0.0/24
    with pytest.raises(ScopeDenied):
        checker.check(parse_target("10.10.0.0/16", allow_cidr=True))

    # 0.0.0.0/0
    with pytest.raises(ScopeDenied):
        checker.check(parse_target("0.0.0.0/0", allow_cidr=True))


def test_scope_private_loopback_and_link_local_resolution() -> None:
    resolver = _fake_resolver(
        {
            "sub.example.com": {IPv4Address("192.168.1.20")},
            "loop.example.com": {IPv4Address("127.0.0.99")},
            "meta.example.com": {IPv4Address("169.254.169.254")},
            "mixed.example.com": {
                IPv4Address("93.184.216.34"),
                IPv4Address("169.254.169.254"),
            },
            "mapped-meta.example.com": {IPv6Address("::ffff:169.254.169.254")},
        }
    )

    strict_checker = ScopeChecker(_make_scope(allow_private_ips=False), resolver=resolver)
    with pytest.raises(ScopeDenied):
        strict_checker.check(parse_target("sub.example.com"))
    with pytest.raises(ScopeDenied):
        strict_checker.check(parse_target("loop.example.com"))
    with pytest.raises(ScopeDenied):
        strict_checker.check(parse_target("meta.example.com"))
    with pytest.raises(ScopeDenied):
        strict_checker.check(parse_target("mixed.example.com"))
    with pytest.raises(ScopeDenied):
        strict_checker.check(parse_target("mapped-meta.example.com"))

    priv_checker = ScopeChecker(_make_scope(allow_private_ips=True), resolver=resolver)
    assert priv_checker.check(parse_target("sub.example.com")).ips == [IPv4Address("192.168.1.20")]
    assert priv_checker.check(parse_target("loop.example.com")).ips == [IPv4Address("127.0.0.99")]
    # Link-local metadata stays denied even when allow_private_ips=True
    with pytest.raises(ScopeDenied):
        priv_checker.check(parse_target("meta.example.com"))
    with pytest.raises(ScopeDenied):
        priv_checker.check(parse_target("mixed.example.com"))
    with pytest.raises(ScopeDenied):
        priv_checker.check(parse_target("mapped-meta.example.com"))


def test_scope_unresolvable_hostname_denied() -> None:
    checker = ScopeChecker(_make_scope(), resolver=_fake_resolver({}))
    with pytest.raises(ScopeDenied) as exc:
        checker.check(parse_target("exact.example.com"))
    assert exc.value.code == ErrorCode.SCOPE_DENIED


# --- 3. Ports and URL port rules ---


def test_scope_port_rules_and_url_default_ports() -> None:
    checker = ScopeChecker(
        _make_scope(allowed_ports=["80", "443", "8000-8100"]),
        resolver=_fake_resolver({"exact.example.com": {IPv4Address("93.184.216.34")}}),
    )

    assert checker.check_ports("443,80,443,8000-8010") == "80,443,8000-8010"

    with pytest.raises(ScopeDenied) as exc:
        checker.check_ports("22,80")
    assert exc.value.code == ErrorCode.PORT_DENIED

    with pytest.raises(ScopeDenied):
        checker.check_ports("8050-8200")

    with pytest.raises(ScopeDenied):
        checker.check_ports("100-50")

    too_many = ",".join(str(p) for p in range(1, 102))
    with pytest.raises(ScopeDenied):
        checker.check_ports(too_many)

    assert checker.check(parse_url("http://exact.example.com/")).port == 80
    assert checker.check(parse_url("https://exact.example.com/")).port == 443
    assert checker.check(parse_url("http://exact.example.com:8080/")).port == 8080

    with pytest.raises(ScopeDenied) as url_port_exc:
        checker.check(parse_url("http://exact.example.com:9000/"))
    assert url_port_exc.value.code == ErrorCode.PORT_DENIED


# --- 4. pin_ip & resolver timeout ---


def test_pin_ip_single_vs_multiple() -> None:
    single_resolver = _fake_resolver({"exact.example.com": {IPv4Address("93.184.216.34")}})
    checker = ScopeChecker(_make_scope(), resolver=single_resolver)
    decision = checker.check(parse_target("exact.example.com"))
    assert pin_ip(decision) == "93.184.216.34"

    multi_resolver = _fake_resolver(
        {
            "exact.example.com": {
                IPv4Address("93.184.216.34"),
                IPv4Address("93.184.216.35"),
            }
        }
    )
    checker_multi = ScopeChecker(_make_scope(), resolver=multi_resolver)
    multi_decision = checker_multi.check(parse_target("exact.example.com"))
    with pytest.raises(PolicyDenied, match="multiple IPs"):
        pin_ip(multi_decision)


def test_default_resolver_timeout_and_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow_getaddrinfo(*_args: object, **_kwargs: object) -> list:
        time.sleep(0.3)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    assert default_resolver("slow.example.com", timeout_s=0.05) == set()

    def fast_getaddrinfo(*_args: object, **_kwargs: object) -> list:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fast_getaddrinfo)
    assert default_resolver("fast.example.com", timeout_s=1.0) == {
        ipaddress.ip_address("93.184.216.34")
    }
