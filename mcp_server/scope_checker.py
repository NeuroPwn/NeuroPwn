"""Top-level scope checker facade (restores original ``mcp_server/scope_checker.py``).

The full implementation lives in :mod:`mcp_server.core.scope_checker` and
:mod:`mcp_server.core.models` (supporting both team-format ``config/scope.json``
and legacy ``mcp_server`` scope configs, DNS pinning, CIDR checks, port checks,
and reserved/private IP enforcement).
"""

from __future__ import annotations

from mcp_server.core.models import ScopeConfig, ScopeLoadResult, load_scope, load_scope_file
from mcp_server.core.scope_checker import (
    ParsedTarget,
    ScopeChecker,
    ScopeDecision,
    parse_target,
    parse_url,
    pin_ip,
)

__all__ = [
    "ParsedTarget",
    "ScopeChecker",
    "ScopeConfig",
    "ScopeDecision",
    "ScopeLoadResult",
    "load_scope",
    "load_scope_file",
    "parse_target",
    "parse_url",
    "pin_ip",
]
