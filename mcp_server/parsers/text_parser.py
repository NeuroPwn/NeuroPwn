"""Shared plain-text fallback parser bounding line count."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext

MAX_TEXT_LINES = 100


def parse_text(stdout: str, _stderr: str, _ctx: ParseContext) -> dict[str, Any]:
    """Split text output into up to 100 lines with line_count and truncated flag."""
    lines = stdout.splitlines()
    return {
        "lines": lines[:MAX_TEXT_LINES],
        "line_count": len(lines),
        "truncated": len(lines) > MAX_TEXT_LINES,
    }
