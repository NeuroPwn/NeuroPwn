# Burp MCP Bridge

## Official Decision Record (ADR — MVP Scope): DEFERRED FOR MVP

- **Status:** **`DEFERRED_MVP`** (recorded programmatically in `mcp_server/integrations/burp/__init__.py` as `BURP_STATUS = "DEFERRED_MVP"`).
- **Decision:** Burp Suite MCP Bridge integration is **formally deferred out of MVP**. No `burp_*` host-adapter or tool is enabled or shipped for MVP.
- **Rationale:**
  1. Phase 0 local-lab history, `send_http1_request` response/redirect behavior, Deny, and unanswered-timeout behaviors remain unverified ([phase0_findings.md](phase0_findings.md)).
  2. Per Amendment A9, Burp integration is optional for MVP; bounded HTTP/API probing is already covered safely by `run_curl` running inside hardened Docker containers.
- **Enforced Guardrails (Verified Automatically):**
  - `mcp_server/config/policies.json` sets `"burp": { "enabled": false, "tool_map": {} }`.
  - `mcp_server/integrations/__init__.py` leaves `ADAPTERS = {}` (`"burp"` is absent).
  - `mcp_server/config/tools.jsonl` defines zero `burp_*` tools.
  - Enforced by `mcp_server/tests/test_security.py::test_cat9_burp_stays_disabled_and_unmapped`.

---

## Status (Phase 0 & Phase-2 Re-Entry Context)

Burp remains **disabled** pending local-lab history and send-request evidence. Burp Community 2026.3.3 and the MCP Server BApp were inspected, but Phase 0 is incomplete; see [phase0_findings.md](phase0_findings.md). Burp is a separate host application/MCP server. NeuroPwn would act as its client; Burp is not embedded and does not run in Docker.

## Why a bridge

| Design | Benefit | Cost / effect |
|---|---|---|
| Orchestrator connects directly to Burp MCP | Less adapter work, one fewer hop | Bypasses NeuroPwn scope, approval, rate, audit, and redaction pipeline; broad project history and tools are exposed; orchestrator manages another server. |
| NeuroPwn bridge (selected) | One enforcement point; filter each history entry; expose a whitelist | Adapter work and connect-per-call latency; Burp must run and Phase 0/live tests must pass; orchestrator connects only to NeuroPwn. |

Verified mapping candidates: `proxy_history -> get_proxy_http_history(count, offset)` and `send_request -> send_http1_request(content, targetHostname, targetPort, usesHttps)`. Expose no other BApp operation, including config editing, Intruder, Scanner, Repeater, Organizer, WebSocket, or task control.

History manifest requires `host: target` (v2 C4) so pipeline scope runs before adapter execution. Adapter must also check every entry, omit out-of-scope details, and return only a dropped count. `send_request` takes a scoped URL and safe method, no custom headers/body, requires approval, and must not follow redirects.

## Enablement gate

Keep `policies.burp.enabled=false` until a fresh local lab entry and request test pass. Use Temporary Project, config-edit tools off, listener on loopback, project/request approval on, and all “Always allow” settings off. Redact secrets. One-time project-history approval was used during inspection; it was not made permanent.

## Finish Phase 0 locally

1. Start authorized Juice Shop; browse only `http://127.0.0.1:3000` through Burp.
2. Query a small history page and record one redacted entry plus pagination behavior.
3. Send one GET to the lab; record response/redirect and approval UI/client behavior for Allow Once, Deny, and timeout.
4. Fill unknown environment fields and teammate answers in `phase0_findings.md`.
5. Run `--check --probe` and marked Burp tests before enabling.

A raw GET to `/mcp` without an MCP session returning 400 is not a transport test. Streamable HTTP, request sending, Deny, timeout, and entry shape remain unverified.