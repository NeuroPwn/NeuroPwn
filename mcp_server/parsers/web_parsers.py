"""Web parser facade (restores original ``mcp_server/parsers/web_parsers.py``).

Active web/API parsers live in:
- :mod:`mcp_server.parsers.http_response_parser` (``http_response`` for ``run_curl``)
- :mod:`mcp_server.parsers.json_parser` (``json``)
- :mod:`mcp_server.parsers.jsonl_parser` (``jsonl``)
- :mod:`mcp_server.parsers.text_parser` (``text``)
"""

from __future__ import annotations

from mcp_server.parsers.http_response_parser import parse_http_response
from mcp_server.parsers.json_parser import parse_json
from mcp_server.parsers.jsonl_parser import parse_jsonl
from mcp_server.parsers.text_parser import parse_text

__all__ = [
    "parse_http_response",
    "parse_json",
    "parse_jsonl",
    "parse_text",
]
