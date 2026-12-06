"""One-tool team transport; native retrieval is delegated unchanged."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from .contracts import INPUT_SCHEMA, PROTOCOL_VERSION, SERVER_INFO, TOOL_NAME
from .remote_client import execute_tool_call

log = logging.getLogger(__name__)


def _rpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_rpc(
    request: Dict[str, Any], db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """Dispatch one JSON-RPC message (None = notification, no response)."""
    if (
        not isinstance(request, dict)
        or request.get("jsonrpc") != "2.0"
        or not isinstance(request.get("method"), str)
    ):
        return _rpc_error(
            request.get("id") if isinstance(request, dict) else None,
            -32600,
            "Invalid Request",
        )
    if request.get("params") is not None and not isinstance(request["params"], dict):
        return _rpc_error(request.get("id"), -32602, "params must be an object")
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return _rpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )
    if method == "ping":
        return _rpc_result(req_id, {})
    if method == "tools/list":
        return _rpc_result(
            req_id,
            {
                "tools": [
                    {
                        "name": TOOL_NAME,
                        "description": (
                            "Retrieve recorded CVE and native evidence for a "
                            "technology + version from the local knowledge base. "
                            "Deterministic: returns database rows only."
                        ),
                        "inputSchema": INPUT_SCHEMA,
                    }
                ]
            },
        )
    if method == "tools/call":
        name = params.get("name")
        if name != TOOL_NAME:
            return _rpc_error(req_id, -32602, f"unknown tool: {name}")
        envelope = execute_tool_call(
            {"tool": name, "arguments": params.get("arguments") or {}}, db_path
        )
        return _rpc_result(
            req_id,
            {
                "content": [
                    {"type": "text", "text": json.dumps(envelope, ensure_ascii=False)}
                ],
                "isError": envelope.get("status") == "error",
            },
        )
    if method == "shutdown":
        return _rpc_result(req_id, None)
    return _rpc_error(req_id, -32601, f"method not found: {method}")


def configure_utf8_stdio() -> None:
    """Use UTF-8 protocol streams even with Windows legacy pipe encodings."""
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="strict")


def serve_stdio(db_path: Optional[str] = None) -> None:
    """Run the MCP server loop: read JSON-RPC from stdin, write replies to stdout."""
    configure_utf8_stdio()
    log.info("mcp tool %s serving on stdio", SERVER_INFO["version"])
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps(_rpc_error(None, -32700, "parse error")))
            sys.stdout.flush()
            continue
        response = handle_rpc(request, db_path)
        if response is not None:
            print(json.dumps(response, ensure_ascii=False))
            sys.stdout.flush()
        if isinstance(request, dict) and request.get("method") == "shutdown":
            break


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="NeuroPwn CVE & RAG MCP tool")
    parser.add_argument(
        "--serve", action="store_true", help="run JSON-RPC 2.0 over stdio"
    )
    parser.add_argument(
        "--call", help="execute one tool call: JSON string or @file.json"
    )
    parser.add_argument("--db", help="knowledge base path (default: auto-resolve)")
    parser.add_argument(
        "--pretty", action="store_true", help="pretty-print JSON output"
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(name)s: %(message)s"
    )

    if args.serve:
        serve_stdio(args.db)
        return 0

    if args.call:
        raw = args.call
        if raw.startswith("@"):
            raw = Path(raw[1:]).read_text(encoding="utf-8")
        call = json.loads(raw)
        envelope = execute_tool_call(call, args.db)
        indent = 2 if args.pretty else None
        print(json.dumps(envelope, indent=indent, ensure_ascii=False))
        return 0 if envelope.get("status") != "error" else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
