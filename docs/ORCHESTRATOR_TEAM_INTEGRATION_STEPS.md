# Orchestrator & MCP Integration Steps (Non-Invasive Bridge + Full P0 Roadmap)

> **Integration Status (Current):** All P0 integration steps below are now **implemented and active** in `core/orchestrator.py`, `core/cli.py`, `core/brain.py`, `config/scope.json`, `verification/poc_bundler.py`, `verification/verifier.py`, and `mcp_server/`:
> - All **15 external MCP tools** (`tools.jsonl`), `ffuf_parser.py`, and `nuclei_parser.py` are shipped and enabled in `config/scope.json`.
> - `verification/` natively parses MCP `run_curl` `response_headers`/`body_excerpt` and top-level `approval` with `data: null`.
> - `ToolGateway._cve_rag_search` routes `RAG_MODE=remote` over Tailscale HTTPS (`memory/rag/remote_client.py`) and falls back cleanly to local SQLite (`RAG_MODE=sqlite`).
> - `core/brain.py` supports both local LLMs (`local`/`ollama`/`lmstudio`/`vllm`) and cloud API providers (`api`/`openai`/`gemini`/`openrouter`/`groq`/`deepseek`/`anthropic`).

This document explains:
1. How to connect `core/orchestrator.py` to the NeuroPwn STDIO MCP server **today with zero changes to teammate files** using `mcp_server/server.py`.
2. How the original `mcp_server/` placeholder files map to the implemented architecture.
3. The exact step-by-step P0 updates to apply to `core/orchestrator.py` and `config/scope.json` when the Orchestrator owner is ready to update team files directly.

---

## 1. Original `mcp_server/` Files Map

The initial repository skeleton defined 10 empty (`0`-byte) placeholder files under `mcp_server/`. All original paths are preserved in `mcp_server/` so teammates can inspect, import, or extend them directly:

| Original Path | Current Role | Active Implementation |
| :--- | :--- | :--- |
| `mcp_server/__init__.py` | Package marker | `mcp_server/__init__.py` |
| `mcp_server/server.py` | **Orchestrator STDIO Bridge + Server Facade** (`handle_tool_call`, `execute_tool_call`, `call_tool`, `OrchestratorMCPBridge`) | Low-level MCP server lives in `mcp_server/core/server.py`; CLI entrypoint is `python -m mcp_server.main --transport stdio` |
| `mcp_server/scope_checker.py` | **Scope Checker Facade** (re-exports `ScopeChecker`, `ScopeDecision`, `load_scope`) | `mcp_server/core/scope_checker.py` & `mcp_server/core/models.py` |
| `mcp_server/parsers/nmap_parser.py` | **Nmap Parser Facade** (re-exports `parse_nmap_xml`, `parse`) | `mcp_server/parsers/nmap_xml_parser.py` (`defusedxml`) |
| `mcp_server/parsers/web_parsers.py` | **Web Parser Facade** (re-exports `parse_http_response`, `parse_json`, `parse_jsonl`, `parse_text`) | `mcp_server/parsers/http_response_parser.py`, `json_parser.py`, `jsonl_parser.py`, `text_parser.py` |
| `mcp_server/parsers/ffuf_parser.py` | Documented stub for future `run_ffuf` parser (`parse_ffuf_output`) | Add via `docs/templates/parser.template.py` + `docs/adding_new_tool.md` |
| `mcp_server/parsers/nuclei_parser.py` | Documented stub for future `run_nuclei` parser (`parse_nuclei_jsonl`) | Add via `docs/templates/parser.template.py` + `docs/adding_new_tool.md` |
| `mcp_server/tools/recon_tools.py` | Catalog & guide for `QUIET` recon tools (`run_dig`, `run_whois`, `run_subfinder` — planned) | Declarative manifests in `mcp_server/config/tools.jsonl` + `mcp_server/core/tool_factory.py` |
| `mcp_server/tools/scan_tools.py` | Catalog & guide for scanning tools (`run_nmap` — **enabled**; `run_nmap_vuln` — planned) | `mcp_server/config/tools.jsonl` + `docker/images/nmap/Dockerfile` |
| `mcp_server/tools/web_tools.py` | Catalog & guide for web/API tools (`run_curl` — **enabled**; `run_httpx`, `run_ffuf`, `run_nuclei`, etc. — planned) | `mcp_server/config/tools.jsonl` + `docker/images/curl/Dockerfile` |

---

## 2. Option A — Plug-and-Play Connection (Zero Edits to `core/` or `config/`)

`core/orchestrator.py` already inspects `mcp_server.server` inside `ToolGateway._auto_external_handler()` (lines 273–282) looking for `handle_tool_call`, `execute_tool_call`, or `call_tool`.

`mcp_server/server.py` exports those functions backed by **`OrchestratorMCPBridge`**, which:
- Does **nothing** at import time (never spawns processes during unit-test imports).
- Lazily launches **one** long-lived `NeuroPwnClient` subprocess (`python -m mcp_server.main --transport stdio`) on the first tool call.
- Reuses that single persistent STDIO MCP session for every tool call in the run.
- Validates responses against `ExecutionResult` and returns the JSON dictionary shape.
- Cleans up cleanly on `shutdown_bridge()` or interpreter exit (`atexit`).

### How to run right now (Demo Scope + Mock Mode)

Set environment variables or call `configure_bridge(...)` before creating `ToolGateway`:

```powershell
$env:NEUROPWN_MOCK = "1"
$env:NEUROPWN_SCOPE_FILE = "docs\scope_demo.json"
python scripts/example_orchestrator_bridge.py
```

Or in Python (without modifying `core/orchestrator.py`):

```python
from core.orchestrator import LeadBoardBridge, MemoryBridge, ToolContext, ToolGateway
from mcp_server.server import configure_bridge, get_bridge, shutdown_bridge

configure_bridge(mock=True, scope_file="docs/scope_demo.json", log_level="WARNING")
try:
    gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)
    ctx = ToolContext(agent_name="recon_agent", state_checked=True)
    result = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"}, ctx)
finally:
    shutdown_bridge()
```

### Important Behavior Caveats under Option A (No Team Edits Yet)
While `core/orchestrator.py` and `config/scope.json` remain untouched:
1. **`config/scope.json` has no `mcp.allowed_tools` block:** If `NEUROPWN_SCOPE_FILE` points to `config/scope.json` as-is, the MCP server fails closed and exposes `[]` tools (`TOOL_NOT_ALLOWED`). Use `docs/scope_demo.json` for demos until Step 3.3 below is applied.
2. **`passive_first: true` in `config/scope.json`:** Shipped tools (`run_nmap`, `run_curl`) are `MODERATE`. Until a `QUIET` tool (`run_dig` / `run_whois` / `run_subfinder`) is added, `passive_first: true` rejects `MODERATE`/`LOUD` tools with `POLICY_DENIED`.
3. **Legacy `ToolGateway._needs_approval()` in `core/orchestrator.py`:** `ToolGateway` still intercepts `BLOCKED_HTTP_METHODS` (`PUT`, `DELETE`, `PATCH`) locally before forwarding to MCP if `ctx.approved` is `False`, whereas MCP uses human out-of-band approval (`approval_required` + `scripts/approve.py`).
4. **LLM-supplied `approve` key:** `Orchestrator.run_agent()` currently passes `"approve"` in payload and `ctx.approved`. `NeuroPwnClient` strips nothing silently; if an agent puts `approve` inside `arguments`, MCP rejects it with `INVALID_INPUT`.

---

## 3. Option B — Full P0 Integration Steps (When Editing Team Files)

When the owners of `core/orchestrator.py` and `config/scope.json` apply the final P0 alignment:

### Step 3.1 — Replace `_auto_external_handler` with Explicit Engagement Session Lifecycle
In `core/orchestrator.py`:
- Create one `OrchestratorMCPBridge` (from `mcp_server.server`) or `NeuroPwnClient` (from `mcp_server.client`) per `Orchestrator` engagement run.
- Call `bridge.list_tools()` / `bridge.status()` on startup to confirm expected tools (`run_nmap`, `run_curl`) and surface scope warnings.
- Call `bridge.shutdown()` in a `try ... finally` block around `Orchestrator.run()`.

### Step 3.2 — Align Approval Flow with Out-of-Band Contract (`CONTRACTS.md`)
In `core/orchestrator.py`:
1. Remove `ctx.approved`, `approval_callback`, `ToolGateway._needs_approval()`, and `"approve"` from `Orchestrator.run_agent()`'s user payload and `_execute_delegation()`.
2. Forward validated tool calls unchanged to MCP (`run_nmap`, `run_curl`).
3. When MCP returns `result["status"] == "approval_required"`:
   - Stop the agent turn loop and return a `blocked` envelope carrying `approval.approval_id`, `approval.state`, `approval.expires_at`, and `error.message`.
   - Prompt the human operator to decide out-of-band via:
     ```powershell
     python scripts/approve.py list
     python scripts/approve.py approve <approval_id> --note "Approved by operator"
     # or deny:
     python scripts/approve.py deny <approval_id> --note "Denied by operator"
     ```
     Ensure both the MCP server and `scripts/approve.py` share the same `NEUROPWN_STORAGE_DIR` (so they read/write the same `state/state.db`).
   - Only after human approval, replay the **exact same** `tool` and `arguments` once. Never replay if denied (`APPROVAL_DENIED`).

### Step 3.3 — Update Team `config/scope.json` Safely
In `config/scope.json` (preserving all existing keys such as `in_scope`, `out_of_scope`, `rules`, `passive_first`, `no_destructive_actions`, `no_dos`, `blocked_http_methods_without_approval`):
- Add the MCP allowlist block listing only shipped enabled tools:
  ```json
  "mcp": {
    "allowed_tools": [
      "run_nmap",
      "run_curl"
    ]
  }
  ```
- Keep `"passive_first": true` in the real engagement scope, and pair it with adding at least one `QUIET` tool (such as `run_dig`) via `scripts/new_tool.py` before running active `MODERATE` scans in production engagements. Use `docs/scope_demo.json` explicitly for local demos.

---

## 4. Wiring `verification/poc_bundler.py` & `verification/verifier.py` to `run_curl`

Per `CONTRACTS.md` and `agents/verifier_agent.md`, `capture_poc_bundle` and `verify_poc_bundle` must route HTTP traffic through `run_curl` rather than calling `requests`/`httpx` directly. When the team wires those `verification/` functions to the live MCP server, keep two exact schema details in mind:

1. **`CurlData` field names (`mcp_server/schemas/execution_result.json`):**
   - MCP `run_curl` returns `data["response_headers"]` and `data["body_excerpt"]`.
   - `verification/poc_bundler.py` (lines 310–311) and `verification/verifier.py` (lines 101–102) currently read `data.get("headers")` and `data.get("body")`.
2. **Safe `approval_required` lookup:**
   - When `run_curl` returns `status == "approval_required"`, `execution_result.json` sets `data: null` and places `approval` at top-level `result["approval"]`.
   - Guard against `data: None` (since `result.get("data", {}).get("approval")` raises `AttributeError` when `"data": null`).

Use a tiny host-side adapter wrapper in `core/orchestrator.py` when wiring `verification` to `mcp_server`:

```python
from mcp_server.server import handle_tool_call


def make_verification_call_tool(external_caller=handle_tool_call):
    """Adapt MCP run_curl ExecutionResult shape for verification/poc_bundler.py & verifier.py."""

    def _call(tool: str, arguments: dict) -> dict:
        res = external_caller(tool, arguments)
        if tool != "run_curl":
            return res

        out = dict(res)
        raw_data = out.get("data")
        if raw_data is None:
            # Ensure (result.get("data") or {}).get("approval") works cleanly
            out["data"] = {}
            return out

        adapted = dict(raw_data)
        if "headers" not in adapted and "response_headers" in adapted:
            adapted["headers"] = adapted["response_headers"]
        if "body" not in adapted and "body_excerpt" in adapted:
            adapted["body"] = adapted["body_excerpt"]
        out["data"] = adapted
        return out

    return _call
```
