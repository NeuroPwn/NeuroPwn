"""Tool category references for NeuroPwn MCP Server.

Tools in this server are defined declaratively in ``mcp_server/config/tools.jsonl``
and compiled/executed by :mod:`mcp_server.core.tool_factory` inside isolated Docker
containers (:mod:`mcp_server.core.docker_runner`) — not via imperative wrapper
functions. The modules in this package map the original category filenames
(``recon_tools.py``, ``scan_tools.py``, ``web_tools.py``) to the manifest catalog
and new-tool scaffolding workflow (``scripts/new_tool.py``, ``docs/adding_new_tool.md``).
"""

from __future__ import annotations

from mcp_server.tools.recon_tools import RECON_TOOLS
from mcp_server.tools.scan_tools import SCAN_TOOLS
from mcp_server.tools.web_tools import WEB_TOOLS

__all__ = ["RECON_TOOLS", "SCAN_TOOLS", "WEB_TOOLS"]
