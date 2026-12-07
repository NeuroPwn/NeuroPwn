# NeuroPwn MCP Server — Complete Project Handbook

This handbook is the single comprehensive developer reference for the **NeuroPwn Custom MCP Server** (`mcp_server/` inside the main `NeuroPwn` repository). Anyone joining the project or picking up development can read this document to understand the architecture, what every single file in `mcp_server/` does, what we accomplished, what remains for teammates, and exact steps to extend or integrate it.

---

## 1. What We Built & Why

**NeuroPwn** splits penetration testing across specialized LLM agents coordinated by an Operator/Orchestrator. Because LLMs must never run arbitrary shell commands or hallucinate findings, the **NeuroPwn Custom MCP Server** sits at the host trust boundary as the single controlled execution gate for all External CLI tools.

### Core Guarantees (Security Rules S1–S12)

1. **S1 — Default Deny:** Targets, ports, and tools not explicitly allowed by `scope.json` and `policies.json` are rejected. Excluded targets (`out_of_scope`) always override allowed targets.
2. **S2 — No Shell Execution:** Containers run via explicit argument vectors (`subprocess.Popen` / `run` with a Python list, `shell=False`). Agents supply typed JSON values only, never raw CLI flags.
3. **S3 — Single Mandatory 13-Step Pipeline:** Every call traverses `ExecutionService.execute()` in `mcp_server/core/execution_service.py` — no bypasses.
4. **S4 — Control-Plane Isolation:** Models cannot alter `scope.json`, `policies.json`, `tools.jsonl`, `engagement_id`, or `approvals`.
5. **S5 — Untrusted Output Hygiene:** ANSI/control sequences are stripped, strings/lists are capped, `metadata.untrusted_output` is always `true`, and every result includes the fixed warning `notice`.
6. **S6 — Secret Redaction:** `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `Bearer` tokens, API keys, `key=value` secrets, and signed or unsigned (`alg: none`) JWTs are replaced with `[REDACTED]` in results, audit logs, and stored evidence.
7. **S7 — Stdio Protocol Integrity:** `stdout` carries MCP JSON-RPC frames only; server logs go to `stderr` or files.
8. **S8 — Hardened Containers:** Containers run with `--rm`, `--init`, `--pull never`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--tmpfs /tmp:rw,nosuid,size=64m`, `--memory`, `--cpus`, `--pids-limit`, non-root `--user`, and `--network none` for offline tools.
9. **S9 — Safe Descriptive Error Surfaces:** Every error returns a clear, actionable `error.message` (naming the rejected IP/port/tool or exit hint) without exposing host filesystem paths or Python tracebacks.
10. **S10 — Fail Closed:** Corrupt or missing `scope.json` / `policies.json` halts execution (`SCOPE_CONFIG_ERROR`); invalid manifest lines in `tools.jsonl` disable only that offending tool.
11. **S11 — Canonical UTC Timestamps:** All timestamps use UTC ISO-8601 ending in `Z`.
12. **S12 — Safe Artifact Collection:** Traversal (`..`), absolute paths, hostile IDs, and symlinks (`os.lstat` + `O_NOFOLLOW`) are refused when collecting or reading evidence.

---

## 2. How Every Request Flows (The 13-Step Pipeline)

Inside `mcp_server/core/execution_service.py`:

1. **Registry Lookup & Enabled Check:** Confirms the tool exists in `Registry` and has `enabled: true` (`UNKNOWN_TOOL` / `TOOL_DISABLED`).
2. **Fail-Closed Config Load + Allowlist:** Loads `scope.json` (via `NEUROPWN_SCOPE_FILE` or `<NEUROPWN_CONFIG_DIR>/scope.json`) and `policies.json`, then checks `scope.allowed_tools` (`SCOPE_CONFIG_ERROR` / `TOOL_NOT_ALLOWED`).
3. **Profile Resolution & Typed Input Normalization:** Validates input keys and types via `tool_factory.py` (`INVALID_INPUT`). Ignores UI-default optional fields (like `ports="1-1000"` on `run_nmap quick`) while strictly rejecting `body` on read-only HTTP methods (`GET`/`HEAD`/`OPTIONS`).
4. **Scope, DNS, and Port Enforcement:** Skipped only when `manifest.network == "none"`. Validates URLs/targets, resolves hostnames, rejects excluded/private/link-local/unspecified IPs unless explicitly permitted, validates `port_list` and URL ports (`SCOPE_DENIED` / `PORT_DENIED`).
5. **Policy Evaluation:** Enforces `allowed_ports` honoring (unless `ports_agnostic: true`), `no_destructive_actions`, `passive_first`, and determines if human approval is needed (`LOUD` OPSEC, `approval: "required"`, or `blocked_http_methods_without_approval`).
6. **Canonical Fingerprint & Deduplication:** Computes SHA-256 over `(engagement_id, tool, canonical_inputs)`. Returns cached result (`status: "deduplicated"`) if a matching `success` exists inside `policies.dedup.window_seconds`.
7. **Out-of-Band Human Approval Gate:** If approval is required, checks `state.db` for an explicit denial (`APPROVAL_DENIED`) or an unexpired unconsumed approval; consumes it atomically once or creates a `pending` `appr-*` record (`APPROVAL_REQUIRED`).
8. **Concurrency & Rate Limiting:** Acquires `ConcurrencyGate` (`BUSY` on timeout) and `TokenBucket` (`RATE_LIMITED`).
9. **Execution:** Builds `argv` (with optional `pin_ip` substitution) and invokes `DockerExecutor` (or `MockExecutor` under `--mock`). Captures bounded `stdout`/`stderr` and `/out` files.
10. **Parsing & Hygiene:** Runs registered parser (`nmap_xml`, `http_response`, `json`, `jsonl`, `text`), strips ANSI/control characters, redacts secrets, and builds `ExecutionResult`.
11. **Result Storage:** Writes redacted result JSON to `results/<engagement_id>/<execution_id>.json`.
12. **SQLite Recording:** Inserts row into `state/state.db` (`executions` table).
13. **Audit Logging:** Appends redacted `AuditRecord` JSON line to `audit_logs/audit.jsonl`.

---

## 3. Complete File-by-File Inventory

### Root & Packaging

| File | Exact Purpose |
| :--- | :--- |
| [pyproject.toml](../pyproject.toml) | Defines `neuropwn-mcp` package (`requires-python = ">=3.11"`), runtime pins (`mcp==2.3.0`, `pydantic>=2,<3`, `defusedxml>=0.7.1`), dev tools (`pytest`, `ruff`, `jsonschema==4.26.0`), pytest markers (`docker`, `burp`, `live`), and ruff lint rules (`E,F,I,B,UP,S`). |
| [README.md](../README.md) | Root team repository README (`docs/PROJECT_HANDBOOK.md` and `docs/ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md` serve as the MCP developer & integration handbooks). |
| [.env.example](../.env.example) | Template listing supported `NEUROPWN_*` environment variables (`NEUROPWN_CONFIG_DIR`, `NEUROPWN_SCOPE_FILE`, `NEUROPWN_STORAGE_DIR`, `NEUROPWN_MOCK`, `NEUROPWN_LOG_LEVEL`, `NEUROPWN_BURP_MCP_URL`). |
| [.gitignore](../.gitignore) | Prevents committing `.venv/`, `.env`, keys, active human-owned `mcp_server/config/scope.json`, and runtime files in `mcp_server/storage/`. |
| [.gitattributes](../.gitattributes) | Enforces `* text=auto eol=lf` to avoid CRLF/LF churn when merging with teammates on Windows/Linux. |

### `mcp_server/` Entry Points, Orchestrator Client & Restored Original Facades

| File | Exact Purpose |
| :--- | :--- |
| [mcp_server/__init__.py](../mcp_server/__init__.py) | Package marker exposing `neuropwn-mcp` package metadata. |
| [mcp_server/main.py](../mcp_server/main.py) | CLI entry point handling `--check` (config + V1–V19 + scope warnings), `--list-tools`, `--mock`, `--transport stdio`, and `stderr`-only logging setup. |
| [mcp_server/client.py](../mcp_server/client.py) | **WP10 Orchestrator Client Kit:** `NeuroPwnClient` async context manager for `core/orchestrator.py`. Defaults to `mock=False` (live Docker mode; pass `mock=True` explicitly for offline/mock testing), launches one server subprocess over stdio, **rejects** calls containing forbidden LLM keys (`approve`, `approved`, `engagement_id`, `force`, `scope`) with `INVALID_INPUT` (never silently sanitizes & executes), validates `ExecutionResult`, exposes human `record_approval()`/`record_denial()`, and provides traversal/symlink-safe `read_evidence()`. |
| [mcp_server/server.py](../mcp_server/server.py) | **Zero-Edit Orchestrator Bridge & Server Facade** (restoring original filename): exports `handle_tool_call`, `execute_tool_call`, and `call_tool` (auto-discovered by `ToolGateway._auto_external_handler()`) over a lazy single-session `OrchestratorMCPBridge`, plus re-exports `create_mcp_server` / `run_stdio`. |
| [mcp_server/scope_checker.py](../mcp_server/scope_checker.py) | **Scope Checker Facade** (restoring original filename): re-exports `ScopeChecker`, `ScopeDecision`, `ParsedTarget`, `parse_target`, `parse_url`, `pin_ip`, and `load_scope`. |
| [mcp_server/tools/](../mcp_server/tools/__init__.py) | Restored original tool category modules (`__init__.py`, `recon_tools.py`, `scan_tools.py`, `web_tools.py`) mapping active tools (`run_nmap`, `run_curl`) and planned tools to declarative manifests in `tools.jsonl`. |

### `mcp_server/core/` (Security & Execution Engine)

| File | Exact Purpose |
| :--- | :--- |
| [mcp_server/core/__init__.py](../mcp_server/core/__init__.py) | Package marker for core engine modules. |
| [mcp_server/core/errors.py](../mcp_server/core/errors.py) | Canonical `Status` (9 values), `ErrorCode` (21 values), `STATUS_FOR_CODE` mapping, and typed exceptions (`InvalidTarget`, `ScopeDenied`, `PolicyDenied`, `Busy`, `PipelineStop`). |
| [mcp_server/core/models.py](../mcp_server/core/models.py) | Pydantic v2 models for manifests (`ToolManifest`, `InputDef`, `ProfileDef`, argv tokens), strict `ExecutionResult` + `NmapData`/`CurlData`, `Policies`, `ScopeConfig`, plus dual-format `parse_scope_dict()` / `load_scope_file()` / `load_scope()` supporting both team (`in_scope`/`out_of_scope`/`rules`/`mcp`) and legacy scope files. |
| [mcp_server/core/manifest_loader.py](../mcp_server/core/manifest_loader.py) | Parses `tools.jsonl` line-by-line cleanly (enforcing max line size, ignoring `#` comments, computing canonical SHA-256 `manifest_hash`, isolating bad lines into `ManifestIssue` without crashing startup). |
| [mcp_server/core/manifest_validator.py](../mcp_server/core/manifest_validator.py) | Semantic validator enforcing **V1–V19** (kind structure, pinned non-`latest` image prefixes, token references, safe literals, dead/unused inputs vs `parser_only`, limit ceilings, capabilities, parser compatibility, unique names/40-tool cap, `default_profile`/`profile_alias`, destructive approval, `target`/`url` scope binding, LOUD rate tokens, int/enum/regex bounds, adapter registration, body/flag binding `V17`, structured token pairing `V18`, `bool` restricted to `when` `V19`). |
| [mcp_server/core/registry.py](../mcp_server/core/registry.py) | Immutable read-only `Registry` holding validated `LoadedTool` objects and startup `ManifestIssue` diagnostics. |
| [mcp_server/core/tool_factory.py](../mcp_server/core/tool_factory.py) | Generates MCP `input_schema` and formatted multi-line `mcp_description()` (with `[approval required]` profile annotations), validates & normalizes typed inputs (`target`, `url`, `port_list`, `enum`, `enum_list`, `int`, `text`, `bool`, `headers`, `body`), handles `profile_alias`, ignores safe Inspector defaults (`ports: "1-1000"` on `quick`), and compiles exact `argv` lists with `pin_ip`, `join`, `each`, `headers`, and `when`. |
| [mcp_server/core/scope_checker.py](../mcp_server/core/scope_checker.py) | Pure-Python syntactic validation (`parse_target`, `parse_url` rejecting octal/hex/integer IP tricks, userinfo, backslashes, leading `-`) and `ScopeChecker` enforcing label-bounded wildcards (including TLD wildcards in `excluded_targets`), CIDR strict-subset checks, IPv4-mapped IPv6 unmapping, 5s timeout DNS resolution, private/loopback/link-local blocking, port checks, `pin_ip()`, and clear rejection reasons. |
| [mcp_server/core/policy_manager.py](../mcp_server/core/policy_manager.py) | Enforces `scope.allowed_tools`, resolves effective profile overrides + ceiling clamping, enforces `ports_agnostic` / `allowed_ports`, `no_destructive_actions`, `passive_first` (waived for `network: "none"`), `blocked_http_methods_without_approval`, and computes detailed `approval_reason` text. |
| [mcp_server/core/fingerprint.py](../mcp_server/core/fingerprint.py) | Computes canonical order/case-independent SHA-256 request fingerprints and `target_key` identifiers for dedup, approvals, and `passive_first` tracking. |
| [mcp_server/core/approval_manager.py](../mcp_server/core/approval_manager.py) | Out-of-band human approval lifecycle (`create_pending`, `approve`, `deny`, `find_usable`, `denied_for`, one-time `consume`, `list`, `show`) backed by SQLite. |
| [mcp_server/core/rate_limiter.py](../mcp_server/core/rate_limiter.py) | Thread-safe `ConcurrencyGate` semaphore (`max_concurrent_executions`), `TokenBucket` rate limiter (`max_rate_rps`), and `effective_rate()`. |
| [mcp_server/core/docker_runner.py](../mcp_server/core/docker_runner.py) | Builds hardened `docker run` commands (`build_docker_command`), caches `docker version` availability checks, inspects local images (15s timeout, `--pull never`), runs ephemeral containers with bounded daemon pipe-draining threads + `finally` cleanup (`DockerRunner.run`), cleans up orphaned containers (`cleanup_orphans`), and reports `IMAGE_MISSING` build hints. |
| [mcp_server/core/redaction.py](../mcp_server/core/redaction.py) | Idempotent `redact_text()` and `redact_obj()` scrubbing sensitive headers, key substrings (`token`/`secret`/`key`/`pass`), `Bearer` tokens, JSON/KV secrets, and signed or unsigned (`alg: none`) JWTs. |
| [mcp_server/core/result_normalizer.py](../mcp_server/core/result_normalizer.py) | Strips ANSI/control characters, caps string lengths and list sizes, attaches `metadata.untrusted_output = true` and fixed `notice`, sanitizes error messages (max 500 chars), and constructs contract-compliant `ExecutionResult` objects. |
| [mcp_server/core/artifact_manager.py](../mcp_server/core/artifact_manager.py) | Confines all storage under `NEUROPWN_STORAGE_DIR` (`evidence/`, `results/`), validates IDs, blocks symlinks (`S_ISLNK` + `O_NOFOLLOW`) and path traversal, redacts text artifacts, enforces `max_bytes_per_execution`, and reads snapshots for deduplication. |
| [mcp_server/core/audit_logger.py](../mcp_server/core/audit_logger.py) | Thread-safe append-only JSONL writer (`AuditLogger.write`) that validates `AuditRecord`, redacts inputs, never raises into callers, and counts write failures in `.failures`. |
| [mcp_server/core/state_store.py](../mcp_server/core/state_store.py) | Thread-safe SQLite store in WAL mode (`busy_timeout=5000`) persisting `executions` and `approvals` with canonical UTC timestamps (`format_utc_iso` / `parse_utc_iso`) and atomic `mark_consumed()`. |
| [mcp_server/core/execution_service.py](../mcp_server/core/execution_service.py) | Orchestrates the 13-step `ExecutionService.execute()` pipeline, `MockExecutor`, safe `SCOPE_CONFIG_ERROR` sanitization, curl exit-code diagnostics, and `_finalize_outcome()`. |
| [mcp_server/core/server.py](../mcp_server/core/server.py) | Low-level MCP `Server` wiring (`on_list_tools`, `on_call_tool`), indented `ExecutionResult` text + `structured_content`, and built-in `neuropwn_status` + `collect_scope_warnings()`. |

### `mcp_server/parsers/`, `schemas/`, `config/`, `integrations/`, `storage/`

| File | Exact Purpose |
| :--- | :--- |
| [mcp_server/parsers/__init__.py](../mcp_server/parsers/__init__.py) | Registers compatible parsers (`json`, `jsonl`, `text`, `nmap_xml`, `http_response`) in `PARSERS` and `FORMAT_COMPATIBILITY` and defines `ParseContext` / `ParseError`. |
| [mcp_server/parsers/json_parser.py](../mcp_server/parsers/json_parser.py) | Bounded JSON stdout parser (wraps non-dict JSON values in `{"value": ...}`). |
| [mcp_server/parsers/jsonl_parser.py](../mcp_server/parsers/jsonl_parser.py) | Bounded JSON-lines parser returning `{"items": [...], "count": N, "skipped_lines": M}`. |
| [mcp_server/parsers/text_parser.py](../mcp_server/parsers/text_parser.py) | Bounded line-oriented plain-text parser returning `{"lines": [...], "line_count": N}`. |
| [mcp_server/parsers/nmap_xml_parser.py](../mcp_server/parsers/nmap_xml_parser.py) & `nmap_parser.py` | Secure `defusedxml` parser converting Nmap `-oX -` XML output into strict `NmapData` (rejects XXE / DTD / billion-laughs), with `nmap_parser.py` re-exporting it under the original filename. |
| [mcp_server/parsers/http_response_parser.py](../mcp_server/parsers/http_response_parser.py) & `web_parsers.py` | Parses `curl -i`/`-I` responses into strict `CurlData` (skips 1xx interim blocks without eating body, joins duplicate headers, lowercases & redacts secrets, captures bounded `body_excerpt`, `response_sha256`, `redirect_location`, handles runner truncation), with `web_parsers.py` re-exporting active web parsers (`ffuf_parser.py` and `nuclei_parser.py` remain documented planned stubs). |
| [mcp_server/schemas/execution_request.json](../mcp_server/schemas/execution_request.json) | Authored v1 Draft 2020-12 JSON Schema covering all 15 External `run_*` tools. |
| [mcp_server/schemas/execution_result.json](../mcp_server/schemas/execution_result.json) | Authored v1 Draft 2020-12 JSON Schema for `ExecutionResult`, including `evidence_file`, `approval.expires_at`, `NmapData`, `CurlData`, 9 statuses, and 21 error codes. |
| [mcp_server/schemas/examples.json](../mcp_server/schemas/examples.json) | Contract conformance test vectors (18 valid + 22 invalid requests, 12 valid + 18 invalid results). |
| [mcp_server/schemas/tool_manifest.json](../mcp_server/schemas/tool_manifest.json) | Auto-generated JSON Schema exported by `scripts/export_schemas.py` for validating `tools.jsonl` lines. |
| [mcp_server/config/policies.json](../mcp_server/config/policies.json) | Global ceilings (`timeout_s`, `memory_mb`, `cpus`, `pids`, `max_output_bytes`), allowed image prefix (`neuropwn/`), zero capabilities, dedup/response limits, and disabled Burp config. |
| [mcp_server/config/tools.jsonl](../mcp_server/config/tools.jsonl) | Shipped tool manifest lines for `run_nmap` and `run_curl`. |
| [mcp_server/config/scope.example.json](../mcp_server/config/scope.example.json) | Example team-format scope enabling `run_nmap` and `run_curl`. *(Human-owned `scope.json` is gitignored.)* |
| [mcp_server/integrations/__init__.py](../mcp_server/integrations/__init__.py) & [integrations/burp/__init__.py](../mcp_server/integrations/burp/__init__.py) | Empty adapter registry (`ADAPTERS = {}`) and formal `BURP_STATUS = "DEFERRED_MVP"` deferral marker. |
| `mcp_server/storage/*/.gitkeep` | Empty tracked directory placeholders for runtime `audit_logs/`, `evidence/`, `results/`, and `state/`. |

### `docker/images/` & `scripts/`

| File | Exact Purpose |
| :--- | :--- |
| [docker/images/nmap/Dockerfile](../docker/images/nmap/Dockerfile) | Multi/pinned Alpine 3.21 image (`sha256:bc214871...`) installing `nmap 7.95` under non-root `USER 10001:10001` (`neuropwn/nmap:7.95-r1`), no `ENTRYPOINT`. |
| [docker/images/curl/Dockerfile](../docker/images/curl/Dockerfile) | Pinned Alpine 3.21 image (`sha256:bc214871...`) installing `curl 8.14.1` under non-root `USER 10001:10001` (`neuropwn/curl:8.14.1-r1`), no `ENTRYPOINT`. |
| [scripts/setup_host.py](../scripts/setup_host.py) | Verifies Python `>= 3.11`, `mcp==2.3.0`, Docker binary & daemon reachability, creates storage subdirs, and seeds `scope.json` if missing. |
| [scripts/build_images.py](../scripts/build_images.py) | Builds local Docker tool images declared in `tools.jsonl` (supports `--only run_<name>` and `--no-cache`). |
| [scripts/check_images.py](../scripts/check_images.py) | Inspects enabled Docker tool images locally (15s timeout) and warns if any image defaults to root. |
| [scripts/approve.py](../scripts/approve.py) | Human out-of-band CLI (`list`, `show`, `approve`, `deny`) supporting both team and legacy scope formats and `NEUROPWN_SCOPE_FILE`. |
| [scripts/new_tool.py](../scripts/new_tool.py) | One-command scaffolder generating `Dockerfile`, mock fixture, unit test, and validated `tools.jsonl` entry for new tools. |
| [scripts/example_orchestrator_client.py](../scripts/example_orchestrator_client.py) & [example_orchestrator_bridge.py](../scripts/example_orchestrator_bridge.py) | Runnable mock-mode demos showing direct async `NeuroPwnClient` usage and zero-edit `core.orchestrator.ToolGateway` integration via `mcp_server.server`. |
| [scripts/export_schemas.py](../scripts/export_schemas.py) | Exports `mcp_server/schemas/tool_manifest.json` from Pydantic models (leaving `execution_request.json` and `execution_result.json` untouched). |

### `docs/` & Templates & Scratch Example

| File | Exact Purpose |
| :--- | :--- |
| [docs/PROJECT_HANDBOOK.md](PROJECT_HANDBOOK.md) | This complete project handbook covering every file, workflow, and handoff step. |
| [docs/orchestrator_integration.md](orchestrator_integration.md) & [ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md](ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md) | Essential guides for `core/orchestrator.py`: zero-edit `mcp_server.server` bridge, full P0 roadmap (`NeuroPwnClient`, human-only approval flow, `config/scope.json`), key rejection, 9 statuses & 21 error codes, safe evidence reading, and `run_curl` rule. |
| [docs/adding_new_tool.md](adding_new_tool.md) | Essential guide for adding the remaining 13 External tools (`scripts/new_tool.py`, Dockerfile rules, manifest fields, injection safety, parsers, fixtures, V1–V19 mistakes). |
| [docs/tool_inputs_for_agents.md](tool_inputs_for_agents.md) | Exact MCP tool schemas verified via `tools/list` for `run_nmap`, `run_curl`, `neuropwn_status`, old-CLI -> MCP migration table, and contract spec for all 13 planned tools. |
| `docs/templates/*` | Starter templates used by teammates and `new_tool.py`: `Dockerfile.template`, `tool_manifest.template.jsonl`, `parser.template.py`, `mock_fixture.template.json`, `test_new_tool.template.py`. |
| `docs/examples/httpx/*` | Complete isolated stranger-test example proving a tool can be added cleanly using the guide/templates alone (`--check`, `--list-tools`, `test_run_httpx.py`). Not enabled in shipped config. |
| [docs/scope_formats.md](scope_formats.md), [docs/team_scope_sample.json](team_scope_sample.json), [docs/scope_demo.json](scope_demo.json) | Documentation and verified samples of team `scope.json`, legacy format, and the ready-to-run local demo scope (`passive_first: false`, `allowed_tools: ["run_nmap", "run_curl"]`). |
| [docs/result_contract.md](result_contract.md), [docs/contracts_README.md](contracts_README.md), [docs/contract_diff.md](contract_diff.md), [docs/contract_issues.md](contract_issues.md) | Contract reference, schema design notes, diff log, and open contract questions (including the proposed `InputType.URL_LIST` for `run_httpx`). |
| [docs/manifest_reference.md](manifest_reference.md), [docs/tool_registration.md](tool_registration.md), [docs/architecture.md](architecture.md), [docs/docker_execution.md](docker_execution.md), [docs/security_policies.md](security_policies.md), [docs/sdk_notes.md](sdk_notes.md) | Detailed architectural specs for manifests, dynamic registration, container hardening, security policies, S7 fixes, and MCP SDK `2.3.0` behavior. |
| [docs/burp_integration.md](burp_integration.md), [docs/phase0_findings.md](phase0_findings.md) | Burp Suite Phase 0 notes and formal ADR deferring the optional bridge out of MVP (`DEFERRED_MVP`). |
| [docs/DEMO_RUNBOOK.md](DEMO_RUNBOOK.md) | Step-by-step Windows PowerShell + OWASP Juice Shop live presentation script (plus `--mock` fallbacks). |
| [docs/TEST_REPORT.md](TEST_REPORT.md), [docs/QA_REPORT.md](QA_REPORT.md), [docs/PROGRESS.md](PROGRESS.md) | Verification reports, S1–S12 evidence matrix, fresh-venv + live-Docker audit transcript, and P01–P09 / S1–S8 / post-merge hardening history. |

### `mcp_server/tests/` (422 Collected Tests: 417 Offline Passed, 5 Opt-In Live Skipped)

| Group | Files | What They Verify |
| :--- | :--- | :--- |
| **Contracts & Schemas** | `test_contracts.py`, `test_contract_conformance.py`, `test_registry.py` | Valid/invalid request & result vectors against `execution_request.json` and `execution_result.json`; schema invariants. |
| **Scope & Policy & Approvals** | `test_scope.py`, `test_scope_formats.py`, `test_policy.py`, `test_policy_methods.py`, `test_approvals.py`, `test_fingerprint.py`, `test_rate_limiter.py` | Target/URL/CIDR/IPv6 checks, team vs legacy scopes, `passive_first`, `blocked_http_methods_without_approval`, approval lifecycle & CLI, fingerprints, token bucket. |
| **Manifests & Tool Factory** | `test_manifest.py`, `test_manifest_new_rules.py`, `test_input_types.py`, `test_tool_factory.py`, `test_run_nmap_naming.py`, `test_nmap_manifest.py`, `test_run_curl_manifest.py`, `test_httpx_example.py` | V1–V19 validation, structured input types (`enum_list`, `bool`, `headers`, `body`, `parser_only`), `profile_alias`, `network: "none"`, hostile argv rejection, `run_nmap`/`run_curl`/`run_httpx` schemas. |
| **Parsers & Fixtures** | `test_parsers.py`, `test_nmap_parser.py`, `test_http_response_parser.py`, `fixtures/nmap/*`, `fixtures/curl/*`, `fixtures/httpx/*`, `fixtures/mock/*`, `fixtures/scope_legacy.json` | XML XXE/billion-laughs safety, `curl` 1xx/HTTP2/redirect/redaction/truncation edge cases, JSON/JSONL/text parsers. |
| **Pipeline, Storage, Redaction, Docker** | `test_execution_service.py`, `test_error_reasons.py`, `test_artifacts.py`, `test_audit.py`, `test_state_store.py`, `test_redaction.py`, `test_docker_command.py`, `test_docker_runner.py`, `test_docker_live.py`, `fixtures/docker/selftest/Dockerfile` | 13-step ordering, descriptive error reasons, symlink/path safety, SQLite WAL, JWT/header redaction, container flags, live Docker container test (`-m docker`). |
| **E2E, Security, Client, Bridge & Scripts** | `test_server.py`, `test_e2e.py`, `test_security.py`, `test_client.py`, `test_bridge_server.py`, `test_remediation.py`, `test_scripts.py`, `test_new_tool_script.py`, `test_nmap_e2e_mock_docker.py`, `test_run_curl_e2e_fake_docker.py`, `conftest.py` | Real MCP stdio discovery/execution, 10-step E2E + `approve.py`, 124 security cases + Burp deferral check across 9 attack categories, `NeuroPwnClient` (`mock=False` default) + live/mock `OrchestratorMCPBridge` (`ToolGateway` auto-discovery & fake-Docker live tests), host CLI script tests, fake & live Juice Shop E2E scans. |

---

## 4. Roadmap to 100% Platform Integration (Next Steps for the Team)

1. **Add `mcp` block to the team's `config/scope.json`:** Add `"mcp": {"allowed_tools": ["run_nmap", "run_curl"]}` (and add new tools as they are built). Remember `passive_first: true` blocks `MODERATE`/`LOUD` tools until a `QUIET` tool (`run_dig`/`run_whois`/`run_subfinder`) succeeds.
2. **Tools Owner builds the remaining 13 tools:** Use `python scripts/new_tool.py` + [docs/adding_new_tool.md](adding_new_tool.md). Decide whether to implement `InputType.URL_LIST` (logged in [docs/contract_issues.md](contract_issues.md)) for multi-URL `run_httpx`.
3. **Orchestrator Owner integrates `core/orchestrator.py`:** Use [mcp_server/server.py](../mcp_server/server.py) for zero-edit `ToolGateway` auto-discovery today, or migrate directly to `NeuroPwnClient` ([mcp_server/client.py](../mcp_server/client.py)) and out-of-band human approvals following [ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md](ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md) and [docs/orchestrator_integration.md](orchestrator_integration.md). Route `verification/` HTTP actions (`capture_poc_bundle`, `verify_poc_bundle`) through `run_curl`.
4. **Live Docker & Demo Rehearsal:** Start Docker Desktop, run `python scripts/build_images.py`, run `pytest -m docker -ra` (`NEUROPWN_LIVE_TESTS=1`), and rehearse [docs/DEMO_RUNBOOK.md](DEMO_RUNBOOK.md). *(Completed: `mcp_server/` is already merged into `NeuroPwn/main` via PR #1 & PR #2.)*
