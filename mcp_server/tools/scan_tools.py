"""Port & service scanning tool category (original ``mcp_server/tools/scan_tools.py``).

Shipped vs. planned tools in this category:
- Active in ``mcp_server/config/tools.jsonl``:
  ``run_nmap`` (``MODERATE`` for ``quick``/``basic`` profiles; ``LOUD`` requiring
  human out-of-band approval for ``full_tcp``). Container image defined in
  ``docker/images/nmap/Dockerfile``; XML parsed by
  ``mcp_server/parsers/nmap_xml_parser.py``.
- Planned: ``run_nmap_vuln``.

All commands are built declaratively from ``tools.jsonl`` manifests via
:mod:`mcp_server.core.tool_factory` and executed in hardened containers via
:mod:`mcp_server.core.docker_runner` (never raw shell strings).
"""

from __future__ import annotations

SCAN_TOOLS: dict[str, str] = {
    "run_nmap": "enabled",
    "run_nmap_vuln": "planned",
}

__all__ = ["SCAN_TOOLS"]
