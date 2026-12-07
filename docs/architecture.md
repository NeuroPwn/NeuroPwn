# NeuroPwn MCP Server Architecture

> Status: P01–P05 and v2 deltas A/B are implemented. Burp was inspected but its adapter is not implemented and remains disabled pending Phase 0. httpx is scratch-only.

## 1. Execution Pipeline (MASTER 5.10)

Every tool execution — whether a Docker CLI tool, host adapter, or mock fixture — passes through the exact same ordered pipeline with zero side doors:

```text
MCP Client (Orchestrator / Sub-Agent)
   |  (stdio JSON-RPC; stdout reserved strictly for MCP protocol)
   v
MCP Server (core/server.py -> asyncio.to_thread)
   |
   v
ExecutionService.execute(tool_name, arguments, caller)
   |
   +-- 1. Resolve tool in Registry ----------> [UNKNOWN_TOOL / TOOL_DISABLED]
   +-- 2. Load scope.json & policies.json ---> [SCOPE_CONFIG_ERROR / TOOL_NOT_ALLOWED]
   +-- 3. Validate & normalize inputs -------> [INVALID_INPUT]
   +-- 4. Scope check (target/DNS/ports) ----> [SCOPE_DENIED / PORT_DENIED]
   +-- 5. Policy check (destructive/passive) -> [POLICY_DENIED]
   +-- 6. Fingerprint & dedup check ---------> [status: deduplicated]
   +-- 7. Human approval check --------------> [APPROVAL_REQUIRED / APPROVAL_DENIED]
   +-- 8. ConcurrencyGate & TokenBucket -----> [BUSY / RATE_LIMITED]
   +-- 9. Executor.run(ExecutionJob) --------> (Docker | HostAdapter | MockExecutor)
   +-- 10. Parse & normalize (clip, strip ANSI/control chars)
   +-- 11. Redact & store artifacts + result JSON (host storage)
   +-- 12. Update SQLite state.db
   +-- 13. Append AuditRecord to audit.jsonl (written for ALL outcomes)
   v
ExecutionResult (untrusted_output: true + fixed notice) -> MCP Client
```

## 2. Core Component Map

- `main.py` — CLI entry (`--mock`, `--check`, `--list-tools`, `--transport stdio`).
- `core/server.py` — Low-level `mcp.server.lowlevel.Server` exposing `neuropwn_status` + dynamic tools filtered by `scope.allowed_tools` on every `list_tools` call. Accepts optional `docker_health()` and `adapter_health()` callables.
- `core/manifest_loader.py` & `core/manifest_validator.py` — Loads `config/tools.jsonl` line-by-line (BOM/CRLF safe) and enforces rules `V1–V16`.
- `core/registry.py` & `core/tool_factory.py` — Immutable `Registry`, strict JSON Schema generator (`additionalProperties: false`), bounded MCP description builder, input normalizer, and `argv` renderer.
- `core/scope_checker.py`, `core/policy_manager.py`, `core/approval_manager.py`, `core/rate_limiter.py` — Security primitives.
- `core/execution_service.py` — Enforces the 13-step pipeline (`Executor` protocol + `MockExecutor`).
- `core/docker_runner.py` — Hardened container runner (`build_docker_command`, `resolve_user`, `DockerRunner`, `DockerExecutor`, `build_docker_health_status`).
- `core/result_normalizer.py`, `core/artifact_manager.py`, `core/redaction.py` — Data hygiene, secret redaction, symlink-safe host artifact collection, bounded outputs.
- `core/state_store.py`, `core/fingerprint.py`, `core/audit_logger.py` — Persistent `state.db`, canonical SHA-256 fingerprints, append-only `audit.jsonl`.
- `integrations/__init__.py` — Explicit host adapter registry (`ADAPTERS`).
- `parsers/__init__.py` — Shared parser registry (`json`, `jsonl`, `text`, `nmap_xml`).

## 3. Trust Boundaries

1. **LLM / MCP Client (Untrusted Control Inputs):** Can only invoke allowed tool names and supply typed tool inputs. Cannot set `engagement_id`, approval flags, Docker images, or arbitrary CLI flags.
2. **Host MCP Server & Config Files (Trusted Control Plane):** `scope.json`, `policies.json`, `tools.jsonl`, and out-of-band `scripts/approve.py` live strictly on the host.
3. **Tool Containers & External Targets (Untrusted Execution / Data Plane):** Containers run unprivileged with `--cap-drop ALL`, `--read-only`, `--pull never`, and no `docker.sock`. All tool outputs are treated strictly as untrusted data (`untrusted_output: true`).

## 4. Integration ownership

The team sheet lists 15 External tools (`run_dig`, `run_whois`, `run_subfinder`, `run_httpx`, `run_whatweb`, `run_nmap`, `run_nuclei`, `run_nmap_vuln`, `run_nikto`, `run_ffuf`, `run_curl`, `run_sqlmap`, `run_dalfox`, `run_cors_scan`, and `run_jwt_scan`) and 8 Internal tools. Internal code that sends HTTP to targets must use this server pipeline, for example through a future `run_curl`; it must not send target requests directly. Agent-specific filtering is deferred to the orchestrator; `scope.json -> allowed_tools` remains the global server allowlist.
