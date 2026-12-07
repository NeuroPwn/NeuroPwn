"""Shared JSON Lines parser tolerating blank and malformed lines."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext


def parse_jsonl(stdout: str, _stderr: str, _ctx: ParseContext) -> dict[str, Any]:
    """Parse line-delimited JSON output into {'items', 'count', 'skipped_lines'}."""
    items: list[Any] = []
    skipped = 0
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            skipped += 1
    return {"items": items, "count": len(items), "skipped_lines": skipped}
