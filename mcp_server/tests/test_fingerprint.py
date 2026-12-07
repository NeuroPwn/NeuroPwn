"""Tests for canonical fingerprinting and target_key extraction."""

from __future__ import annotations

from mcp_server.core.fingerprint import compute, target_key
from mcp_server.core.models import ToolManifest


def _sample_manifest() -> ToolManifest:
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "run_nmap",
            "description": "Scan one authorized host for open ports.",
            "kind": "docker",
            "enabled": True,
            "opsec": "MODERATE",
            "image": "neuropwn/nmap:1.0",
            "entrypoint": "nmap",
            "inputs": [
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "ports", "type": "port_list", "description": "Ports", "required": False},
            ],
            "argv": ["-p", {"input": "ports"}, {"input": "target"}],
            "output": {"mode": "stdout", "format": "xml", "parser": "nmap_xml"},
        }
    )


def test_fingerprint_deterministic_and_order_independent() -> None:
    fp1 = compute("lab-001", "run_nmap", {"target": "127.0.0.1", "ports": "80,443"})
    fp2 = compute("lab-001", "run_nmap", {"ports": "80,443", "target": "127.0.0.1"})
    assert fp1 == fp2
    assert len(fp1) == 64


def test_fingerprint_sensitive_to_every_field() -> None:
    base = compute("lab-001", "run_nmap", {"target": "127.0.0.1", "ports": "80,443"})
    diff_eng = compute("lab-002", "run_nmap", {"target": "127.0.0.1", "ports": "80,443"})
    diff_tool = compute("lab-001", "httpx_probe", {"target": "127.0.0.1", "ports": "80,443"})
    diff_target = compute("lab-001", "run_nmap", {"target": "127.0.0.2", "ports": "80,443"})
    diff_ports = compute("lab-001", "run_nmap", {"target": "127.0.0.1", "ports": "80"})
    assert len({base, diff_eng, diff_tool, diff_target, diff_ports}) == 5


def test_target_key_extracts_normalized_host() -> None:
    docker_manifest = _sample_manifest()
    assert target_key(docker_manifest, {"target": "JUICE.LAB.TEST."}) == "juice.lab.test"

    url_manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "burp_send_request",
            "description": "Send safe HTTP request via Burp bridge.",
            "kind": "host_adapter",
            "opsec": "MODERATE",
            "adapter": "burp",
            "operation": "send_request",
            "inputs": [{"name": "url", "type": "url", "description": "URL", "required": True}],
        }
    )
    assert target_key(url_manifest, {"url": "https://API.LAB.TEST.:8443/v1"}) == "api.lab.test"


def test_fingerprint_canonicalizes_headers_and_enum_list() -> None:
    """A3: headers fingerprint is case-insensitive on header name and order-independent."""
    fp1 = compute(
        "lab-001",
        "run_curl",
        {
            "profile": "GET",
            "url": "http://127.0.0.1/",
            "headers": {"X-Custom": "1", "Authorization": "Bearer abc"},
            "severity": ["high", "critical"],
        },
    )
    fp2 = compute(
        "lab-001",
        "run_curl",
        {
            "profile": "GET",
            "url": "http://127.0.0.1/",
            "headers": {"authorization": "Bearer abc", "x-custom": "1"},
            "severity": ["high", "critical"],
        },
    )
    fp_diff = compute(
        "lab-001",
        "run_curl",
        {
            "profile": "GET",
            "url": "http://127.0.0.1/",
            "headers": {"authorization": "Bearer xyz", "x-custom": "1"},
            "severity": ["high", "critical"],
        },
    )
    assert fp1 == fp2
    assert fp1 != fp_diff
