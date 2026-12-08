# NeuroPwn MCP Server — Implementation Progress

## Prompt Checklist (P01–P09)

| Prompt | Scope | Status | Notes |
| :--- | :--- | :--- | :--- |
| **P01** | Repository skeleton, contracts (`errors.py`, `models.py`), exported JSON Schemas, example configs, draft docs, contract tests | **DONE** | SDK pinned to `mcp==2.3.0`; see `docs/sdk_notes.md`. |
| **P02** | Security primitives (`scope_checker`, `redaction`, `state_store`, `audit_logger`, `fingerprint`, `policy_manager`, `approval_manager`, `rate_limiter`, `scripts/approve.py`) + offline tests | **DONE** | Pure Python offline suite passing; DNS TOCTOU limitation documented in `docs/security_policies.md`. |
| **P03** | Manifest loader & validator (`V1–V16`), immutable registry, tool factory, parsers (`json`, `jsonl`, `text`), artifact manager, result normalizer, `ExecutionService` pipeline, MCP `server.py`, `main.py` (`--mock`, `--check`, `--list-tools`) | **DONE** | Real `stdio_client` subprocess MCP E2E tests passing in `--mock` mode (`154 passed`). |
| **P04** | Shared Docker runner (`docker_runner.py`), `DockerExecutor`, startup `cleanup_orphans()`, `docker_health`, host scripts (`setup_host.py`, `build_images.py`, `check_images.py`), `docs/docker_execution.md` | **DONE** | Live Docker verified on Server `29.10.1`: `setup_host.py` PASS, `test_docker_live.py` PASSED. |
| **P05** | Nmap Dockerfile (`docker/images/nmap/Dockerfile`), XML parser (`nmap_xml_parser.py` via `defusedxml`), XML fixtures, manifest & fake/live E2E tests | **DONE** | Built `neuropwn/nmap:7.95-r1` (`Nmap 7.95` on `alpine:3.21` digest); `check_images.py` PRESENT; live Juice Shop scan PASSED. |
| **P06** | Burp Suite MCP Bridge integration | CUT LINE / DISABLED | Phase 0 facts recorded; lab history and team answers missing; no adapter shipped |
| **P07** | Security and end-to-end tests (lite) | INCOMPLETE | 60 cases authored; full category coverage, execution, and S1–S12 review still needed |
| **P08** | Docs, templates, httpx stranger test | PARTIAL | Docs/templates and scratch example added; verification not run |
| **P09** | Final audit and QA | INCOMPLETE | Reports drafted with honest NOT RUN gaps |

## How to Run (Current Stage: P01–P09 delivered per the Work Log below; Burp disabled)

```bash
# Activate virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Install editable package with dev tools
pip install -e ".[dev]"

# Verify host prerequisites, create storage dirs, and seed scope.json if missing
python scripts/setup_host.py

# Build the Nmap container image locally (requires Docker)
python scripts/build_images.py --only run_nmap
docker run --rm --entrypoint nmap neuropwn/nmap:7.95-r1 --version

# Validate shipped config (policies, scope/scope.example.json, tools.jsonl V1-V16)
python -m mcp_server.main --check

# Inspect enabled Docker tool images locally
python scripts/check_images.py

# List enabled tools
python -m mcp_server.main --list-tools

# Run MCP server in mock mode over stdio (requires scope.json in config dir)
python -m mcp_server.main --mock --transport stdio

# Manage human approvals out-of-band
python scripts/approve.py list

# Lint and run offline tests
ruff check .
pytest -q
```

## Known Issues

- The Burp BApp is installed and was inspected at `127.0.0.1:9876`; the NeuroPwn bridge and live tests remain disabled until the missing local-lab sample and team answers are added to `docs/phase0_findings.md`.
- ~~Running `pytest -m live` unfiltered with `NEUROPWN_LIVE_TESTS=1` hits `test_contracts.py::test_live_marker_is_skipped_by_default`~~ — fixed in Delta A (C5): the test now passes both with and without live mode. Filter Docker live runs with `-m docker`.

## Open Questions

- Verify in P06 whether `burp_proxy_history` requires a `target` filter input to satisfy `V12` (`5.3`). — **Resolved by C4:** required `host` input of type `target` plus per-entry scope filtering.

## Delta v2 Progress (2026-12-04)

| Delta | Status | Evidence |
|---|---|---|
| **A (C1)** rename `nmap_scan` → `run_nmap` + C5 | **DONE** (`bc0f056`) | `ruff` clean; `pytest -ra` = **203 passed, 3 skipped**; `--check` lists `run_nmap`; `export_schemas.py` diff empty; `nmap_scan` remains only in this log's historical note |
| **B** `docs/result_contract.md` | **DONE** | real Docker `run_nmap quick` against Juice Shop (`172.17.0.2:3000`): `success`, artifact `stdout` 2161 bytes, SHA-256 verified; real `denied` run (`artifacts: []`); `approval_required` captured; mock artifacts are `[]` by design |


## Delta v2 continuation (2026-12-04)

| Stage | Status | Evidence / blocker |
|---|---|---|
| C — add-a-tool docs/templates + httpx | PARTIAL | Added guide, templates, scratch manifest/Dockerfile/fixtures and MCP mock test. Build/check/MCP commands not run because execution access is denied here. |
| D — Burp Phase 0 | CUT LINE APPLIED | Verified Community 2026.3.3, BApp settings, SSE connection and two schemas; no Juice Shop history item, no send/deny/timeout observations, team answers unknown; Burp remains disabled. |
| E — P07 lite/P08-P09 lite | INCOMPLETE | Reports/runbook added; 60 security cases were added but not run; full category coverage, QA, and fresh-venv run remain outstanding. |

### Manual work remaining

- Fill missing Phase 0 local-lab history/request evidence and collect six team answers; exact Sunday-morning delivery hour is unknown.
- Run commands in docs/TEST_REPORT.md and docs/QA_REPORT.md from the project venv and Docker Desktop.
- Complete P07-lite suite and S1–S12 line-level review before treating this repo as submission-ready.

## Amendments Alignment Progress (2026-12-06)

| Stage | Amendment | Status | Verified Evidence |
|---|---|---|---|
| S1 | A0 (`run_nmap` naming + `C5`) | **DONE** (`bc0f056`, baseline `9c6589e`) | `ruff check .` clean; `pytest -ra` = `266 passed, 3 skipped`; `--check` clean |
| S2 | A1 (result contract + `evidence_file` + conformance tests) | **DONE** (`be52fa7`) | Authored `execution_request.json`, `execution_result.json`, `examples.json` installed in `mcp_server/schemas/`; `export_schemas.py` generates only `tool_manifest.json` (0 diff); `Draft202012Validator` checked 18 valid + 22 invalid requests, 12 valid + 18 invalid results; Pydantic checked 12 valid + 18 invalid results; all 9 pipeline statuses + real MCP stdio mock call conform and write `evidence_file`; `ruff check .` clean; `pytest -ra` = **275 passed, 3 skipped**; `--check` clean |
| S3 | A2 + A6 field (team `scope.json` + optional `mcp` block + `NEUROPWN_SCOPE_FILE`) | **DONE** (`e2503fb`) | Dual-format `load_scope`/`load_scope_file` (`team` + `legacy`), `ScopeConfig.blocked_http_methods_without_approval`, TLD wildcard exclusions (`*.gov`, `*.mil`), `docs/team_scope_sample.json`, `docs/scope_demo.json`, `docs/scope_formats.md`, `passive_first` & empty-`allowed_tools` warnings in `--check` and `neuropwn_status`; `ruff check .` clean; `pytest -ra` = **297 passed, 3 skipped** |
| S4 | A3, A4, A5, A6 policy (structured inputs, tokens, `profile_alias`, `network: "none"`, method approval) | **DONE** (`367b5d3`) | Added `enum_list`/`bool`/`headers`/`body`/`parser_only`, `join`/`each`/`headers` argv tokens, V17–V19, `profile_alias`, `network: "none"` (V12 waived, `--network none`), A6 method approval, header/body redaction, canonical header fingerprints, regenerated `tool_manifest.json`, updated `docs/manifest_reference.md`; `ruff check .` clean; `pytest -ra` = **314 passed, 3 skipped**; `--check` clean |
| S5 | A8 (`run_curl` + `http_response` parser, zero core changes) | **DONE** (`654b180`) | Built & verified `neuropwn/curl:8.14.1-r1` (`curl 8.14.1` on Alpine 3.21), added `http_response_parser.py` (19 parser tests + manifest/E2E/live tests), live Docker GET against Juice Shop (`172.17.0.2:3000`) passed (HTTP 200 + `evidence_file` + schema valid), mock fixture + `docs/tool_inputs_for_agents.md`; `git diff -- mcp_server/core/` empty; `ruff check .` clean; `pytest -ra` = **338 passed, 4 skipped**; `--check` clean |
| S6 | A7 docs + A9 + teammate guides, templates, `run_httpx` stranger test | **DONE** (`5ee5e97`) | Authored/updated `docs/orchestrator_integration.md`, `docs/tool_inputs_for_agents.md` (from real `--mock` `tools/list` + the then-13 unimplemented contract tools — since superseded: all 15 External tools are now implemented, `tools.jsonl` V1–V16), `docs/adding_new_tool.md` (worked `run_nmap` + `run_curl` examples, V1–V19 messages), all 5 `docs/templates/*`, isolated `docs/examples/httpx/` stranger test (`--check`, `--list-tools`, `test_run_httpx.py` + `test_httpx_example.py` = 6 passed, zero core edits), `README.md`, and logged `args_run_httpx.urls` `url_list` gap in `docs/contract_issues.md` |
| S7 | Security suite (9 categories), MCP stdio E2E, S1–S12 hardening, Demo Runbook & Test Report | **DONE** (`c973d2b`) | Authored 124 security tests across all 9 categories (`test_security.py`) + full 10-step MCP stdio E2E (`test_e2e.py` with real `scripts/approve.py` CLI), fixed 3 TDD-proven defects (`docker_runner.py` drain-thread `finally:`, `redaction.py` `alg:none` JWT regex, `scripts/approve.py` team `scope.json` + `NEUROPWN_SCOPE_FILE`), authored copy-paste Windows `docs/DEMO_RUNBOOK.md` and S1–S12 `docs/TEST_REPORT.md`; `ruff check .` clean; `pytest -q` = **403 passed, 4 skipped** |
| S8 | Final independent audit & QA report | **DONE** (`16b80af`) | Fresh-venv clean run (`pip install -e ".[dev]"`, `ruff check .` clean, `pytest -q` = **403 passed, 4 skipped**, `--check` clean, `export_schemas.py` 0 diff, `setup_host.py` PASS, `check_images.py` both `[PRESENT]`); live Docker `-m docker` = **3 passed** against Juice Shop (`172.17.0.2:3000`); real MCP stdio transcript validated with `Draft202012Validator`; 9/9 statuses & 21/21 error codes & V1–V19 zero drift; added `.gitattributes` (`* text=auto eol=lf`) and fixed storage path doc drift; wrote `docs/QA_REPORT.md` |
| WP10 + Final Polish | Integration kit (`mcp_server/client.py`, `scripts/example_orchestrator_client.py`), `scripts/new_tool.py` scaffolder, MCP Inspector UX, 15s Docker inspect timeout, full `NEUROPWN_SCOPE_FILE` test isolation | **DONE** (`011327a`..`6290335`) | Added `NeuroPwnClient`, `scripts/new_tool.py`, formatted MCP descriptions, descriptive error reasons (`ea4b19a`), `README.md` + `docs/PROJECT_HANDBOOK.md`; `ruff check .` clean; `pytest -q` = **408 passed, 4 skipped** |
| Security Remediation | P1 #5 (bounded artifact streaming), P1 #6 (`run_curl` `--resolve` IP pinning), P1 #7 (ownership-aware `cleanup_orphans`), P1 #8 (approval doc alignment + reject forbidden LLM keys in `NeuroPwnClient`), P2 #9 (`new_tool.py` explicit `--rate-flag` + `enabled: false`) | **DONE** | Fixed `ArtifactManager.collect_out_files` & `_read_regular_file` & `NeuroPwnClient.read_evidence` bounded streaming reads; added `run_curl` `--resolve` IP pinning + multi-IP fail-closed; added `neuropwn.instance_id` & `neuropwn.expires_at` lease to `DockerRunner`; aligned `docs/orchestrator_integration.md` `appr-` schema; updated `scripts/new_tool.py`; added `test_remediation.py`; `ruff check .` clean; `pytest -q` = **412 passed, 4 skipped** |
| Post-Merge Integration & Final Hardening | Merged PR #1 (`dc7013e`) & PR #2 (`c8a8b29`), zero-edit `mcp_server/server.py` bridge + owner-task clean shutdown + restored facades, `NeuroPwnClient(mock=False)` default, live-mode bridge & fake-Docker tests, formal Burp `DEFERRED_MVP` decision, standalone `scripts/*.py` `sys.path` guard, `verification/` contract notes, full doc reconciliation | **DONE** | Fresh `NeuroPwn` clone (`c8a8b29`) + `.venv` verified: `ruff check mcp_server scripts` clean, `pytest -q mcp_server/tests` = **418 passed, 5 skipped** (`423` collected; 5 live Docker/lab tests skipped with Docker Desktop stopped), `pytest -q tests/test_local_gateway.py` = **10 passed**, `--check` = `[OK]`, `example_orchestrator_client.py` & `example_orchestrator_bridge.py` exit `0`, zero teammate files modified |
| Orchestrator/Agents/Scope-Approval Stabilization | `ToolGateway.execute()` `allowed_tools` hard check (rejects even `CALLABLE_BY`/`EXTERNAL_TOOLS` members); human-only out-of-band approval flow (no `approve` key in prompts/contexts/MCP args; `approval_required`/`APPROVAL_DENIED` responses preserved with `approval_id` surfaced → agent stops `blocked`; exactly one no-approve re-run of the same delegation after `scripts/approve.py` confirmation; `--approve-all` gated to `--mock-llm`); unified scope resolution (`--scope` > `$NEUROPWN_SCOPE_FILE` fail-closed > `mcp_server/config/scope.json` > repo-root `config/scope.json` > `scope.example.json`) and `NEUROPWN_STORAGE_DIR` matching `mcp_server/main.py`; agent prompt conformance vs `tools.jsonl` (all **15** External tools implemented); `tests/test_orchestrator_stabilization.py` | **DONE** | Unit/Mock tier: `pytest tests/` = **195 passed + 9 subtests**, `pytest mcp_server/tests -q --ignore=mcp_server/tests/test_docker_live.py` = 0 regressions, `python -m mcp_server.main --check` clean. Live Docker tier (`-m docker`) **NOT RUN** in this patch — Docker daemon unavailable. |

### Manual Steps Owed by the User / Team (Post-Merge)

- Share `docs/ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md`, `docs/orchestrator_integration.md`, `docs/tool_inputs_for_agents.md`, and `mcp_server/schemas/execution_request.json` + `execution_result.json` with the orchestrator owner to transition `core/orchestrator.py` from the Option A zero-edit `mcp_server.server` bridge to Option B (`NeuroPwnClient` + out-of-band human approvals).
- Share `docs/adding_new_tool.md` + `docs/templates/` + `docs/examples/httpx/` with the tools owner, and ask the team to add an `mcp` block (`allowed_tools`) to `config/scope.json` (plus at least one `QUIET` tool before running active scans under `passive_first: true`).
- Decide whether to approve adding `InputType.URL_LIST` (logged in `docs/contract_issues.md`) for multi-URL `run_httpx` calls in the tools-owner phase.
- Start Docker Desktop locally when ready for live container validation (`python scripts/build_images.py` + `NEUROPWN_LIVE_TESTS=1 pytest -m docker -ra`) and rehearse [docs/DEMO_RUNBOOK.md](DEMO_RUNBOOK.md).
