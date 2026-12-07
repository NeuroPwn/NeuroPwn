"""Tests for S4 (Amendment A3, A4): enum_list, bool, headers, body, argv tokens, profile_alias."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.errors import ErrorCode, PipelineStop
from mcp_server.core.models import ToolManifest
from mcp_server.core.scope_checker import ScopeDecision, parse_target, parse_url
from mcp_server.core.tool_factory import (
    build_argv,
    mcp_input_schema,
    normalize_inputs,
    resolve_profile,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
REQUEST_SCHEMA_PATH = REPO_ROOT / "mcp_server" / "schemas" / "execution_request.json"


def _rich_manifest(**overrides: Any) -> ToolManifest:
    base: dict[str, Any] = {
        "schema_version": 1,
        "name": "test_rich_tool",
        "description": "Test-only tool exercising enum_list, bool, headers, body, and tokens.",
        "kind": "docker",
        "opsec": "MODERATE",
        "image": "neuropwn/rich:1.0",
        "entrypoint": "rich",
        "inputs": [
            {"name": "url", "type": "url", "description": "Target URL", "required": True},
            {
                "name": "severity",
                "type": "enum_list",
                "values": ["info", "low", "medium", "high", "critical"],
                "default": ["critical", "high"],
                "description": "Severity filter list",
            },
            {
                "name": "match_codes",
                "type": "enum_list",
                "values": [200, 204, 301, 302, 403],
                "min_items": 1,
                "max_items": 4,
                "unique": True,
                "description": "HTTP status codes",
            },
            {
                "name": "auto_calibrate",
                "type": "bool",
                "default": True,
                "description": "Enable auto calibration",
            },
            {
                "name": "headers",
                "type": "headers",
                "description": "Custom HTTP headers",
            },
            {
                "name": "body",
                "type": "body",
                "max_length": 500,
                "description": "HTTP request body",
            },
            {
                "name": "include_body",
                "type": "bool",
                "default": True,
                "parser_only": True,
                "description": "Include response body in parsed output",
            },
        ],
        "argv": [
            "-s",
            {"input": "severity", "join": ","},
            {"when": "match_codes", "then": [{"each": "match_codes", "flag": "-mc"}]},
            {"when": "auto_calibrate", "then": ["-ac"]},
            {"headers": "headers", "flag": "-H"},
            {"when": "body", "then": ["--data-raw", {"input": "body"}]},
            {"input": "url"},
        ],
        "output": {"mode": "stdout", "format": "text", "parser": "text"},
    }
    base.update(overrides)
    return ToolManifest.model_validate(base)


def _method_alias_manifest() -> ToolManifest:
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "test_http_tool",
            "description": "Test-only tool using profile_alias='method' and uppercase profiles.",
            "kind": "docker",
            "opsec": "MODERATE",
            "image": "neuropwn/http:1.0",
            "entrypoint": "curl",
            "profile_alias": "method",
            "default_profile": "GET",
            "inputs": [
                {"name": "url", "type": "url", "description": "Target URL", "required": True},
                {"name": "headers", "type": "headers", "description": "Headers"},
                {"name": "body", "type": "body", "description": "Body"},
                {
                    "name": "include_body",
                    "type": "bool",
                    "default": True,
                    "parser_only": True,
                    "description": "Include body in output",
                },
            ],
            "profiles": {
                "GET": {
                    "description": "Send GET request",
                    "argv": ["-X", "GET", {"headers": "headers", "flag": "-H"}, {"input": "url"}],
                },
                "POST": {
                    "description": "Send POST request",
                    "approval": "required",
                    "argv": [
                        "-X",
                        "POST",
                        {"headers": "headers", "flag": "-H"},
                        {"when": "body", "then": ["--data-raw", {"input": "body"}]},
                        {"input": "url"},
                    ],
                },
            },
            "output": {"mode": "stdout", "format": "text", "parser": "text"},
        }
    )


def _url_decision(url: str) -> ScopeDecision:
    parsed = parse_url(url)
    return ScopeDecision(
        normalized=parsed.normalized,
        host=parsed.host,
        port=parsed.port,
        ips=[ipaddress.ip_address("127.0.0.1")],
        is_ip=parsed.is_ip,
    )


def test_enum_list_valid_canonical_order_and_invalid_cases() -> None:
    m = _rich_manifest()
    # Canonical order follows manifest values order (not caller order)
    norm = normalize_inputs(
        m,
        None,
        {
            "url": "http://127.0.0.1:3000/api",
            "severity": ["critical", "low"],
            "match_codes": [403, 200],
        },
    )
    assert norm["severity"] == ["low", "critical"]
    assert norm["match_codes"] == [200, 403]
    assert norm["auto_calibrate"] is True
    assert norm["include_body"] is True

    # Invalid cases: wrong JSON types, empty, duplicates, out-of-values, type mismatch, too many
    bad_cases: list[dict[str, Any]] = [
        {"severity": "high"},
        {"severity": []},
        {"severity": ["high", "high"]},
        {"severity": ["urgent"]},
        {"match_codes": ["200"]},  # string != int
        {"match_codes": [True]},  # bool != int
        {"match_codes": [200, 204, 301, 302, 403]},  # > max_items=4
        {"severity": [200]},  # int != str
    ]
    for bad in bad_cases:
        with pytest.raises(PipelineStop) as exc_info:
            normalize_inputs(m, None, {"url": "http://127.0.0.1:3000/", **bad})
        assert exc_info.value.code == ErrorCode.INVALID_INPUT, f"Case not rejected: {bad}"


def test_bool_strict_json_types() -> None:
    m = _rich_manifest()
    assert normalize_inputs(
        m, None, {"url": "http://127.0.0.1:3000/", "auto_calibrate": False}
    )["auto_calibrate"] is False

    for bad_bool in ("true", "false", 1, 0, "1", []):
        with pytest.raises(PipelineStop) as exc_info:
            normalize_inputs(
                m, None, {"url": "http://127.0.0.1:3000/", "auto_calibrate": bad_bool}
            )
        assert exc_info.value.code == ErrorCode.INVALID_INPUT


def test_headers_valid_and_all_security_rejections() -> None:
    m = _rich_manifest()
    norm = normalize_inputs(
        m,
        None,
        {
            "url": "http://127.0.0.1:3000/",
            "headers": {"X-Custom-Id": "abc 123; id", "Authorization": "Bearer secret123"},
        },
    )
    assert norm["headers"] == {"X-Custom-Id": "abc 123; id", "Authorization": "Bearer secret123"}

    bad_headers: list[Any] = [
        "not-a-dict",
        ["X-A: 1"],
        {"Host": "evil.com"},
        {"hOsT": "evil.com"},
        {"content-length": "99"},
        {"Transfer-Encoding": "chunked"},
        {"CONNECTION": "close"},
        {"Upgrade": "websocket"},
        {"expect": "100-continue"},
        {"proxy-authorization": "Basic x"},
        {"X-Test": "1", "x-test": "2"},  # duplicate differing only by case
        {"Bad Name": "1"},
        {"X-CRLF": "a\r\nInjected: 1"},
        {"X-LF": "a\nInjected: 1"},
        {"X-NUL": "a\x00b"},
        {"X-Long": "a" * 2001},
        {"X-Int": 123},
        {f"X-H-{i}": "v" for i in range(11)},  # > 10 headers
    ]
    for bad in bad_headers:
        with pytest.raises(PipelineStop) as exc_info:
            normalize_inputs(m, None, {"url": "http://127.0.0.1:3000/", "headers": bad})
        assert exc_info.value.code == ErrorCode.INVALID_INPUT, f"Bad headers accepted: {bad}"


def test_body_valid_leading_dash_and_rejections() -> None:
    m = _rich_manifest()
    # Leading '-' and hostile chars are accepted as ONE argv element (protected by V17)
    norm = normalize_inputs(
        m,
        None,
        {"url": "http://127.0.0.1:3000/", "body": "-oN /tmp/pwn; id\n'quoted'"},
    )
    assert norm["body"] == "-oN /tmp/pwn; id\n'quoted'"

    for bad_body in (123, {"a": 1}, "a\x00b", "x" * 501):
        with pytest.raises(PipelineStop) as exc_info:
            normalize_inputs(m, None, {"url": "http://127.0.0.1:3000/", "body": bad_body})
        assert exc_info.value.code == ErrorCode.INVALID_INPUT


def test_build_argv_for_join_each_headers_when_bool_and_hostile_values() -> None:
    m = _rich_manifest()
    url = "http://127.0.0.1:3000/test"
    norm = normalize_inputs(
        m,
        None,
        {
            "url": url,
            "severity": ["critical", "high"],
            "match_codes": [301, 200],
            "auto_calibrate": True,
            "headers": {"X-Test": "val with spaces; id", "Accept": "application/json"},
            "body": "-oN evil; id",
        },
    )
    argv = build_argv(m, None, norm, {"url": _url_decision(url)}, rate=10)
    assert all(isinstance(elem, str) for elem in argv)
    assert argv == [
        "-s",
        "high,critical",
        "-mc",
        "200",
        "-mc",
        "301",
        "-ac",
        "-H",
        "X-Test: val with spaces; id",
        "-H",
        "Accept: application/json",
        "--data-raw",
        "-oN evil; id",
        url,
    ]

    # When bool is False, '-ac' is omitted; omitted optional headers/body/match_codes omitted
    norm_false = normalize_inputs(m, None, {"url": url, "auto_calibrate": False})
    argv_false = build_argv(m, None, norm_false, {"url": _url_decision(url)}, rate=10)
    assert argv_false == ["-s", "high,critical", url]


def test_profile_alias_schema_resolution_and_rejection_of_profile_arg() -> None:
    m = _method_alias_manifest()
    schema = mcp_input_schema(m)
    assert "method" in schema["properties"]
    assert "profile" not in schema["properties"]
    assert schema["properties"]["method"]["enum"] == ["GET", "POST"]
    assert schema["properties"]["method"]["default"] == "GET"

    # Default resolves to GET; internal normalized dict stores under 'profile'
    prof = resolve_profile(m, {"url": "http://127.0.0.1:3000/"})
    assert prof == "GET"
    norm = normalize_inputs(m, prof, {"url": "http://127.0.0.1:3000/"})
    assert norm["profile"] == "GET"
    assert norm["include_body"] is True

    # Sending 'profile' instead of 'method' MUST be INVALID_INPUT
    with pytest.raises(PipelineStop) as exc_info:
        resolve_profile(m, {"url": "http://127.0.0.1:3000/", "profile": "GET"})
    assert exc_info.value.code == ErrorCode.INVALID_INPUT
    with pytest.raises(PipelineStop) as exc_info2:
        normalize_inputs(m, None, {"url": "http://127.0.0.1:3000/", "profile": "GET"})
    assert exc_info2.value.code == ErrorCode.INVALID_INPUT

    # Sending body on GET fails because GET argv does not use 'body'
    with pytest.raises(PipelineStop) as exc_info3:
        normalize_inputs(
            m,
            "GET",
            {"url": "http://127.0.0.1:3000/", "method": "GET", "body": "x"},
        )
    assert exc_info3.value.code == ErrorCode.INVALID_INPUT

    # Uppercase POST works with body
    norm_post = normalize_inputs(
        m,
        resolve_profile(m, {"url": "http://127.0.0.1:3000/", "method": "POST", "body": "ok"}),
        {"url": "http://127.0.0.1:3000/", "method": "POST", "body": "ok"},
    )
    assert norm_post["profile"] == "POST"
    assert norm_post["body"] == "ok"


def test_generated_mcp_schema_matches_execution_request_constructs() -> None:
    """mcp_input_schema for headers, body, bool, enum_list matches execution_request.json."""
    req_schema = json.loads(REQUEST_SCHEMA_PATH.read_text(encoding="utf-8"))
    curl_props = req_schema["$defs"]["args_run_curl"]["properties"]
    nuclei_props = req_schema["$defs"]["args_run_nuclei"]["properties"]

    m = _rich_manifest()
    gen = mcp_input_schema(m)["properties"]

    # headers construct matches execution_request.json
    assert gen["headers"]["type"] == curl_props["headers"]["type"]
    assert gen["headers"]["maxProperties"] == curl_props["headers"]["maxProperties"]
    assert gen["headers"]["propertyNames"] == curl_props["headers"]["propertyNames"]
    assert gen["headers"]["additionalProperties"] == curl_props["headers"]["additionalProperties"]

    # body construct matches execution_request.json
    assert gen["body"]["type"] == curl_props["body"]["type"]
    assert gen["body"]["pattern"] == curl_props["body"]["pattern"]
    assert gen["body"]["maxLength"] == 500

    # bool construct matches execution_request.json
    assert gen["auto_calibrate"]["type"] == curl_props["include_body"]["type"]
    assert gen["auto_calibrate"]["default"] is True

    # enum_list construct matches execution_request.json
    assert gen["severity"]["type"] == nuclei_props["severity"]["type"]
    assert gen["severity"]["minItems"] == nuclei_props["severity"]["minItems"]
    assert gen["severity"]["uniqueItems"] == nuclei_props["severity"]["uniqueItems"]
    assert gen["severity"]["items"] == nuclei_props["severity"]["items"]
    assert gen["severity"]["default"] == nuclei_props["severity"]["default"]

    # Ensure parse_target import used for completeness
    assert parse_target("127.0.0.1").normalized == "127.0.0.1"
