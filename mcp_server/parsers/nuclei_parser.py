"""Placeholder for future Nuclei JSONL parser (``mcp_server/parsers/nuclei_parser.py``).

``run_nuclei`` is not yet shipped in ``mcp_server/config/tools.jsonl``. When adding
``run_nuclei``, implement ``parse_nuclei_jsonl(stdout, stderr, context)`` following
``docs/templates/parser.template.py`` and ``docs/adding_new_tool.md``, then
register it in :mod:`mcp_server.parsers`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext


def parse_nuclei_jsonl(stdout: str, stderr: str, context: ParseContext) -> dict[str, Any]:
    """Parse raw Nuclei JSONL output into structured findings (not yet implemented)."""
    raise NotImplementedError(
        "run_nuclei parser is not implemented yet. "
        "Follow docs/templates/parser.template.py and docs/adding_new_tool.md."
    )


__all__ = ["parse_nuclei_jsonl"]
