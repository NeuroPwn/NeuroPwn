"""Burp Suite MCP Bridge integration package (formally deferred for MVP).

Status: ``DEFERRED_MVP``

Per Amendment A9 and Phase 0 findings (``docs/phase0_findings.md``), the Burp
Suite MCP adapter is intentionally **not** enabled for MVP:

- ``mcp_server/config/policies.json`` keeps ``burp.enabled: false`` and
  ``tool_map: {}``.
- ``mcp_server.integrations.ADAPTERS`` registers no ``burp`` host adapter.
- ``mcp_server/config/tools.jsonl`` ships no ``burp_*`` manifest entries.
- ``run_curl`` inside hardened Docker covers MVP HTTP/API probing.

See ``docs/burp_integration.md`` for the formal ADR and Phase-2 re-entry criteria.
"""

from __future__ import annotations

BURP_STATUS = "DEFERRED_MVP"
BURP_DEFERRAL_REASON = (
    "Burp Suite MCP bridge is formally deferred for MVP (Amendment A9); "
    "run_curl covers MVP HTTP probing in hardened Docker containers while "
    "policies.burp.enabled remains false."
)

__all__ = ["BURP_DEFERRAL_REASON", "BURP_STATUS"]
