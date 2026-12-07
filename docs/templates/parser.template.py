"""Stdlib-only parser template for a genuinely new tool output format."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from mcp_server.parsers.base import ParseError

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext

MAX_INPUT_CHARS = 1_000_000


def parse_tool_output(stdout: str, _stderr: str, _context: ParseContext) -> dict[str, Any]:
    """Parse bounded tool output into structured JSON-serializable data."""
    if len(stdout) > MAX_INPUT_CHARS:
        raise ParseError("Tool output exceeds parser input limit.")
    items: list[Any] = []
    skipped_lines = 0
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            items.append(json.loads(stripped))
        except json.JSONDecodeError:
            skipped_lines += 1
    if not items:
        raise ParseError("No parseable records found in tool output.")
    return {"items": items, "count": len(items), "skipped_lines": skipped_lines}


# Registration steps in mcp_server/parsers/__init__.py:
# 1. Import parse_tool_output at the top of mcp_server/parsers/__init__.py.
# 2. Add "my_format": parse_tool_output to PARSERS.
# 3. Add "my_format" to FORMAT_COMPATIBILITY[OutputFormat.<FORMAT>].
# 4. Add unit tests with sanitized fixtures under mcp_server/tests/.
