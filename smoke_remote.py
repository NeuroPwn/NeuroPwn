"""Second-device real retrieval smoke. Read a key privately; never print it."""

import getpass
import json
import os

from memory.rag.remote_client import execute_tool_call

if os.environ.get("RAG_MODE") != "remote":
    raise SystemExit("Set RAG_MODE=remote explicitly.")
if not os.environ.get("RAG_API_URL"):
    raise SystemExit("Set RAG_API_URL to the verified private HTTPS base URL.")
if not os.environ.get("RAG_API_KEY"):
    os.environ["RAG_API_KEY"] = getpass.getpass("Per-client RAG API key (hidden): ")
request = {
    "tool": "cve_rag_search",
    "arguments": {
        "technology": "log4j",
        "query": "CVE-2021-44228",
        "version": "2.14.1",
    },
}
out = execute_tool_call(request)
vulns = (out.get("result") or {}).get("vulnerabilities") or []
result = {
    "tool": out.get("tool"),
    "status": out.get("status"),
    "cves": [r["cve_id"] for r in vulns if isinstance(r, dict) and r.get("cve_id")],
    "transport_error": (out.get("meta") or {}).get("transport_error"),
    "note": "This receipt is cross-device evidence only when actually run on a second authorized device.",
}
print(json.dumps(result, indent=2))
raise SystemExit(
    1 if (out.get("status") != "success" or "CVE-2021-44228" not in result["cves"]) else 0
)
