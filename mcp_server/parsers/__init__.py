
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from mcp_server.core.models import OutputFormat
from mcp_server.parsers.ffuf_parser import parse_ffuf_output
from mcp_server.parsers.http_response_parser import parse_http_response
from mcp_server.parsers.json_parser import parse_json
from mcp_server.parsers.jsonl_parser import parse_jsonl
from mcp_server.parsers.nmap_xml_parser import parse_nmap_xml
from mcp_server.parsers.nuclei_parser import parse_nuclei_jsonl
from mcp_server.parsers.text_parser import parse_text


class ParseError(Exception):
    pass


@dataclass(frozen=True)
class ParseContext:

    tool: str
    profile: str | None = None
    inputs: dict[str, Any] = field(default_factory=dict)


ParserFn = Callable[[str, str, ParseContext], dict[str, Any]]

PARSERS: dict[str, ParserFn] = {
    "json": parse_json,
    "jsonl": parse_jsonl,
    "text": parse_text,
    "nmap_xml": parse_nmap_xml,
    "http_response": parse_http_response,
    "ffuf_json": parse_ffuf_output,
    "nuclei_jsonl": parse_nuclei_jsonl,
}


FORMAT_COMPATIBILITY: dict[OutputFormat, set[str]] = {
    OutputFormat.JSON: {"json", "ffuf_json"},
    OutputFormat.JSONL: {"jsonl", "nuclei_jsonl"},
    OutputFormat.TEXT: {"text", "http_response"},
    OutputFormat.XML: {"nmap_xml"},
}


def register_parser(name: str, fn: ParserFn) -> None:
    PARSERS[name] = fn


def get_parser(name: str) -> ParserFn:
    parser = PARSERS.get(name)
    if parser is None:
        raise ParseError(f"Parser {name!r} is not registered.")
    return parser


def is_parser_compatible(output_format: OutputFormat, parser_name: str) -> bool:
    allowed_for_format = FORMAT_COMPATIBILITY.get(output_format, set())
    known = set(PARSERS.keys()) | {
        name for names in FORMAT_COMPATIBILITY.values() for name in names
    }
    return parser_name in known and parser_name in allowed_for_format
