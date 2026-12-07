"""Tests for shared parsers registry and json/jsonl/text parsers."""

from __future__ import annotations

import pytest

from mcp_server.core.models import OutputFormat
from mcp_server.parsers import (
    PARSERS,
    ParseContext,
    ParseError,
    get_parser,
    is_parser_compatible,
)


def test_parser_registry_and_compatibility() -> None:
    assert set(PARSERS.keys()) == {"json", "jsonl", "text", "nmap_xml", "http_response"}
    assert is_parser_compatible(OutputFormat.JSON, "json") is True
    assert is_parser_compatible(OutputFormat.JSONL, "jsonl") is True
    assert is_parser_compatible(OutputFormat.TEXT, "text") is True
    assert is_parser_compatible(OutputFormat.TEXT, "http_response") is True
    assert is_parser_compatible(OutputFormat.XML, "nmap_xml") is True
    assert is_parser_compatible(OutputFormat.XML, "json") is False
    assert is_parser_compatible(OutputFormat.JSON, "unknown_p") is False
    assert callable(get_parser("nmap_xml"))


def test_json_parser_object_array_and_invalid() -> None:
    ctx = ParseContext(tool="sample_tool")
    parser = get_parser("json")

    assert parser('{"a": 1}', "", ctx) == {"object": {"a": 1}}
    assert parser('[1, 2]', "", ctx) == {"items": [1, 2]}

    with pytest.raises(ParseError):
        parser("", "", ctx)
    with pytest.raises(ParseError):
        parser("{broken json", "", ctx)
    with pytest.raises(ParseError):
        parser('"just_a_string"', "", ctx)


def test_jsonl_parser_tolerates_blank_and_garbage_lines() -> None:
    ctx = ParseContext(tool="subfinder")
    parser = get_parser("jsonl")

    raw = '\n{"host":"a.lab.test"}\nnot-json\n\n{"host":"b.lab.test"}\n{bad\n'
    res = parser(raw, "", ctx)
    assert res == {
        "items": [{"host": "a.lab.test"}, {"host": "b.lab.test"}],
        "count": 2,
        "skipped_lines": 2,
    }


def test_text_parser_truncates_over_100_lines() -> None:
    ctx = ParseContext(tool="txt_tool")
    parser = get_parser("text")

    raw = "\n".join(f"line-{i}" for i in range(125))
    res = parser(raw, "", ctx)
    assert res["line_count"] == 125
    assert len(res["lines"]) == 100
    assert res["truncated"] is True
