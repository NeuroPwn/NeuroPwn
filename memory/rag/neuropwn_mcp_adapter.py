"""Owned MCP entry point; protected team cve_mcp_tool.py is not modified."""

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from memory.rag.remote_client import execute_tool_call
from memory.rag.server import handle_rpc, main, serve_stdio

__all__ = ["execute_tool_call", "handle_rpc", "serve_stdio"]

if __name__ == "__main__":
    raise SystemExit(main())
