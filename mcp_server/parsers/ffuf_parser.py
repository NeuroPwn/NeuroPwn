"""Placeholder for future ffuf output parser (``mcp_server/parsers/ffuf_parser.py``).

``run_ffuf`` is not yet shipped in ``mcp_server/config/tools.jsonl``. When adding
``run_ffuf``, implement ``parse_ffuf_output(stdout, stderr, context)`` following
``docs/templates/parser.template.py`` and ``docs/adding_new_tool.md``, then
register it in :mod:`mcp_server.parsers`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext


def parse_ffuf_output(stdout: str, stderr: str, context: ParseContext) -> dict[str, Any]:
    """Parse raw ffuf JSON output into structured findings (not yet implemented)."""
    raise NotImplementedError(
        "run_ffuf parser is not implemented yet. "
        "Follow docs/templates/parser.template.py and docs/adding_new_tool.md."
    )


__all__ = ["parse_ffuf_output"]
