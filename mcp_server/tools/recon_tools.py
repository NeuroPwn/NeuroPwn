"""Passive / QUIET reconnaissance tool category (original ``mcp_server/tools/recon_tools.py``).

Shipped vs. planned tools in this category:
- Planned (not yet enabled in ``mcp_server/config/tools.jsonl``):
  ``run_dig``, ``run_whois``, ``run_subfinder``.

Important note for ``passive_first: true`` engagements:
Implementing at least one ``QUIET`` tool here (for example ``run_dig`` or
``run_subfinder``) unlocks ``MODERATE``/``LOUD`` active tools automatically when
``passive_first`` is enabled in ``config/scope.json``.

To scaffold a new tool in this category:
    python scripts/new_tool.py run_dig --opsec QUIET --adapter docker ...
See ``docs/adding_new_tool.md`` and ``docs/examples/httpx/`` for complete steps.
"""

from __future__ import annotations

RECON_TOOLS: dict[str, str] = {
    "run_dig": "planned",
    "run_whois": "planned",
    "run_subfinder": "planned",
}

__all__ = ["RECON_TOOLS"]
