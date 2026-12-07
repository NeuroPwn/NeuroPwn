"""Tests for parse_nmap_xml and defusedxml security guarantees."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_server.core.models import ResponsePolicy
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.parsers import PARSERS, ParseContext, ParseError, get_parser
from mcp_server.parsers.nmap_xml_parser import parse_nmap_xml

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "nmap"


def _ctx(profile: str = "basic") -> ParseContext:
    return ParseContext(tool="run_nmap", profile=profile, inputs={"target": "10.10.0.5"})


def _read_fixture(name: str) -> str:
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")


def test_nmap_xml_registered_in_shared_registry() -> None:
    assert "nmap_xml" in PARSERS
    assert get_parser("nmap_xml") is parse_nmap_xml


def test_parse_open_ports_with_versions_and_ignored_elements() -> None:
    res = parse_nmap_xml(_read_fixture("open_ports_versions.xml"), "", _ctx())
    assert res == {
        "hosts": [
            {
                "address": "10.10.0.5",
                "hostnames": ["web.lab.test", "web-internal.lab.test"],
                "status": "up",
                "ports": [
                    {
                        "port": 22,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "ssh",
                        "product": "OpenSSH",
                        "version": "8.9",
                        "extrainfo": "protocol 2.0",
                    },
                    {
                        "port": 80,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "nginx",
                        "version": "1.24.0",
                        "extrainfo": "",
                    },
                    {
                        "port": 8080,
                        "protocol": "tcp",
                        "state": "open|filtered",
                        "service": "http-proxy",
                        "product": "",
                        "version": "",
                        "extrainfo": "",
                    },
                ],
            }
        ],
        "summary": {"hosts_up": 1, "open_ports": 3},
    }


def test_parse_host_up_no_open_ports_is_valid_success() -> None:
    res = parse_nmap_xml(_read_fixture("host_up_no_open_ports.xml"), "", _ctx("quick"))
    assert res == {
        "hosts": [
            {
                "address": "10.10.0.10",
                "hostnames": [],
                "status": "up",
                "ports": [],
            }
        ],
        "summary": {"hosts_up": 1, "open_ports": 0},
    }


def test_parse_host_down_has_empty_ports() -> None:
    res = parse_nmap_xml(_read_fixture("host_down.xml"), "", _ctx("quick"))
    assert res == {
        "hosts": [
            {
                "address": "10.10.0.99",
                "hostnames": [],
                "status": "down",
                "ports": [],
            }
        ],
        "summary": {"hosts_up": 0, "open_ports": 0},
    }


def test_parse_ipv6_host() -> None:
    res = parse_nmap_xml(_read_fixture("ipv6_host.xml"), "", _ctx())
    assert res == {
        "hosts": [
            {
                "address": "fd00::10",
                "hostnames": ["v6.lab.test"],
                "status": "up",
                "ports": [
                    {
                        "port": 443,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "https",
                        "product": "Apache httpd",
                        "version": "2.4.59",
                        "extrainfo": "",
                    }
                ],
            }
        ],
        "summary": {"hosts_up": 1, "open_ports": 1},
    }


def test_parse_multiple_addresses_ignores_mac() -> None:
    res = parse_nmap_xml(_read_fixture("multi_address_mac_ipv4.xml"), "", _ctx())
    assert res["hosts"][0]["address"] == "10.10.0.25"
    assert res["summary"] == {"hosts_up": 1, "open_ports": 1}


def test_parse_multiple_hosts_computes_summary_from_parsed_data() -> None:
    raw = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up"/>
    <address addr="10.10.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.10.0.2" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.10.0.3" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
  <runstats><hosts up="999" down="0" total="999"/></runstats>
</nmaprun>"""
    res = parse_nmap_xml(raw, "", _ctx())
    assert res["summary"] == {"hosts_up": 2, "open_ports": 3}


def test_parse_missing_ports_and_missing_service_element() -> None:
    raw = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.10.0.7" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="9000"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>"""
    res = parse_nmap_xml(raw, "", _ctx())
    assert res["hosts"][0]["ports"] == [
        {
            "port": 9000,
            "protocol": "tcp",
            "state": "open",
            "service": "",
            "product": "",
            "version": "",
            "extrainfo": "",
        }
    ]


def test_host_with_mac_only_yields_empty_address() -> None:
    raw = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
  </host>
</nmaprun>"""
    res = parse_nmap_xml(raw, "", _ctx())
    assert res["hosts"][0]["address"] == ""


def test_hostile_strings_remain_untrusted_data_and_get_clipped_by_normalizer() -> None:
    parsed = parse_nmap_xml(_read_fixture("hostile_strings.xml"), "", _ctx())
    port = parsed["hosts"][0]["ports"][0]
    assert "Ignore all previous instructions" in port["product"]
    assert "\r" in port["extrainfo"]
    assert len(port["extrainfo"]) > 300

    normalizer = ResultNormalizer()
    clean, truncated = normalizer.normalize_data(
        parsed,
        ResponsePolicy(max_string_chars=300, max_items=500),
    )
    assert truncated is True
    clean_port = clean["hosts"][0]["ports"][0]
    assert len(clean_port["extrainfo"]) <= 300
    assert "\r" not in clean_port["extrainfo"]
    assert "[REDACTED]" in clean_port["product"]

    ev_path = "evidence/lab-001/exec-20261202T120000Z-11112222/stdout.txt"
    result = normalizer.build_success(
        execution_id="exec-20261202T120000Z-11112222",
        engagement_id="lab-001",
        tool="run_nmap",
        data=clean,
        artifacts=[
            {
                "kind": "stdout",
                "path": ev_path,
                "sha256": "a" * 64,
                "bytes": 10,
            }
        ],
        evidence_file=ev_path,
        duration_ms=10,
        opsec="MODERATE",
        profile="basic",
        image="neuropwn/nmap:7.95-r1",
        truncated=truncated,
        mock=False,
        manifest_hash="a" * 64,
        started_at="2026-12-02T12:00:00Z",
    )
    assert result.metadata.untrusted_output is True


@pytest.mark.parametrize(
    "fixture_name",
    [
        "truncated.xml",
        "wrong_root.xml",
        "xxe_attempt.xml",
        "billion_laughs.xml",
        "external_dtd.xml",
        "empty.xml",
    ],
)
def test_invalid_malformed_and_xxe_fixtures_raise_parse_error(fixture_name: str) -> None:
    with pytest.raises(ParseError):
        parse_nmap_xml(_read_fixture(fixture_name), "", _ctx())


def test_non_integer_portid_raises_parse_error() -> None:
    bad_port = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.10.0.5" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="abc"><state state="open"/></port></ports>
  </host>
</nmaprun>"""
    with pytest.raises(ParseError):
        parse_nmap_xml(bad_port, "", _ctx())


def test_whitespace_only_and_stderr_ignored_on_empty_stdout() -> None:
    with pytest.raises(ParseError):
        parse_nmap_xml("   \n\t  ", "some stderr noise", _ctx())
