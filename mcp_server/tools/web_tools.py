"""Web & API testing tool category (original ``mcp_server/tools/web_tools.py``).

Shipped vs. planned tools in this category:
- Active in ``mcp_server/config/tools.jsonl``:
  ``run_curl`` (``MODERATE`` for ``GET``/``HEAD``/``OPTIONS``; requires human
  out-of-band approval for ``POST`` or blocked HTTP methods). Uses DNS pinning
  via ``--resolve`` in :mod:`mcp_server.core.docker_runner` and parses HTTP
  responses with :mod:`mcp_server.parsers.http_response_parser`.
- Planned (stubs in ``mcp_server/parsers/`` & ``docs/examples/httpx/``):
  ``run_httpx``, ``run_whatweb``, ``run_nikto``, ``run_ffuf``, ``run_nuclei``,
  ``run_sqlmap``, ``run_dalfox``, ``run_cors_scan``, ``run_jwt_scan``.

To scaffold a new tool in this category, run ``python scripts/new_tool.py`` and
follow ``docs/adding_new_tool.md``.
"""

from __future__ import annotations

WEB_TOOLS: dict[str, str] = {
    "run_curl": "enabled",
    "run_httpx": "planned",
    "run_whatweb": "planned",
    "run_nikto": "planned",
    "run_ffuf": "planned",
    "run_nuclei": "planned",
    "run_sqlmap": "planned",
    "run_dalfox": "planned",
    "run_cors_scan": "planned",
    "run_jwt_scan": "planned",
}

__all__ = ["WEB_TOOLS"]
