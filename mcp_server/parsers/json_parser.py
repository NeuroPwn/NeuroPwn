"""Shared JSON parser for CLI tools emitting JSON objects or arrays."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext


def parse_json(stdout: str, _stderr: str, _ctx: ParseContext) -> dict[str, Any]:
    """Parse JSON stdout into {'items': [...]} or {'object': {...}}."""
    from mcp_server.parsers import ParseError

    raw = stdout.strip()
    if not raw:
        raise ParseError("Empty output where JSON was expected.")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON output: {exc.msg}") from exc

    if isinstance(parsed, list):
        return {"items": parsed}
    if isinstance(parsed, dict):
        return {"object": parsed}
    raise ParseError(f"Expected JSON object or array, got {type(parsed).__name__}.")
