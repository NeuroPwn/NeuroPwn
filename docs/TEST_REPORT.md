# Test & Security Hardening Report (S7 Baseline + Post-Merge Hardening)

## 0. Latest Verified Run (Post-Merge Hardening on `NeuroPwn`)

Executed in a fresh Python `3.14.5` virtual environment cloned from `https://github.com/NeuroPwn/NeuroPwn.git` after updating `NeuroPwnClient` (`mock=False` default), adding live-mode `OrchestratorMCPBridge` tests (with a fake Docker CLI shim and live-mode stdio validation), and formalizing Burp Suite MVP deferral (`BURP_STATUS = "DEFERRED_MVP"`):

- **Lint (`ruff check mcp_server scripts`):** `All checks passed!` (`exit 0`)
- **MCP Offline + Bridge/Client/Security Suite (`pytest -q mcp_server/tests`):** **`417 passed, 5 skipped in 27.55s`** (`422` collected; the `5` skipped tests are the opt-in `NEUROPWN_LIVE_TESTS=1` `@pytest.mark.docker` / `@pytest.mark.live` checks, skipped cleanly because Docker Desktop daemon was not started during this offline run).
- **Team Gateway Test (`pytest -q tests/test_local_gateway.py`):** **`10 passed in 0.18s`** (`exit 0`)
- **Config Preflight (`python -m mcp_server.main --check` with `NEUROPWN_SCOPE_FILE=docs\scope_demo.json`):** `[OK]` (`run_nmap` and `run_curl` enabled, `0` manifest issues)
- **Live-Mode Bridge E2E Verification (`test_bridge_server.py`):**
  - `test_bridge_live_mode_stdio_without_mock_flag`: Verified real stdio `mock=False` initialization, `neuropwn_status`, `SCOPE_DENIED`, `APPROVAL_REQUIRED`, and fail-closed `DOCKER_UNAVAILABLE`/`IMAGE_MISSING` when Docker Desktop is stopped.
  - `test_bridge_live_mode_end_to_end_with_fake_docker_binary`: Verified `ToolGateway` (`core/orchestrator.py`) auto-discovering `mcp_server.server` in live mode (`mock=False`) driving `DockerExecutor`/`DockerRunner`, parsers, out-of-band human approval, and evidence reading end-to-end.
- **Demo Scripts (`scripts/example_orchestrator_client.py`, `scripts/example_orchestrator_bridge.py`):** Both exited `0`.
- **Burp Suite Status:** **Formally deferred for MVP (`DEFERRED_MVP`)** — see [burp_integration.md](burp_integration.md) and `mcp_server/integrations/burp/__init__.py`.

---

## 1. Summary (Historical S7 Baseline)

All offline unit, contract conformance, scope format, manifest validation, parser, security (9 categories, 124 tests), and end-to-end MCP stdio (1 full 10-step flow) tests pass after the final S7 edits, with `ruff check .` clean.

- **Lint (`ruff check .`):** `All checks passed!` (`exit 0`)
- **Offline suite (`pytest -q`):** `403 passed, 4 skipped` (`exit 0`; the 4 skipped tests are the opt-in `NEUROPWN_LIVE_TESTS=1` Docker/lab tests)
- **Host/Docker readiness (`scripts/setup_host.py`, `scripts/check_images.py`):** PASS on Docker Server `29.10.1` (`neuropwn/nmap:7.95-r1` and `neuropwn/curl:8.14.1-r1` both `[PRESENT]`)

---

## 2. Test Coverage by Category

| Category | Tests | Status | Evidence / File |
| :--- | ---: | :--- | :--- |
| Cat 1 — Scope bypass (hostnames, URLs, numeric IPs, IPv6-mapped, DNS traps, excluded targets, `allowed_tools`) | 59 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat1_*`) |
| Cat 2 — Argv / header / body injection & flag-bound Docker argv check | 19 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat2_*`) |
| Cat 3 — Malicious manifests (14 bad entries dropped while valid tool survives) | 1 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat3_*`) |
| Cat 4 — Approval bypass, override keys, cross-engagement, expiry, denial, 2-thread consume race, `run_curl` methods | 14 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat4_*`) |
| Cat 5 — Dedup / anti-loop (window, changed input, failure non-dedup, canonical fingerprint) | 1 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat5_*`) |
| Cat 6 — Information leakage (redaction incl. `alg:none` JWT, audit/evidence/result checks, path traversal, symlink ignored) | 17 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat6_*`) |
| Cat 7 — Prompt injection (inert data, `untrusted_output: true`, fixed `notice`, scope/policy intact) | 1 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat7_*`) |
| Cat 8 — Robustness (malformed MCP args, corrupted scope/DB mid-run, unwritable storage, audit failures, drain-thread cleanup) | 10 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat8_*`) |
| Cat 9 — Static source guards (`shell=True`, `eval`/`exec`, `print()`, `--privileged`, `docker.sock`, direct HTTP, Burp disabled) | 2 | **PASS** | `mcp_server/tests/test_security.py` (`test_cat9_*`) |
| **Security Suite Subtotal (`test_security.py`)** | **124** | **PASS** | 0 failed, 0 skipped |
| Full MCP stdio E2E flow (`test_e2e.py` + real `scripts/approve.py` CLI + `execution_result.json` + `audit.jsonl` + `state.db` + `evidence_file`) | 1 | **PASS** | `mcp_server/tests/test_e2e.py` |
| Other offline unit/contract/parser/manifest/scope/docker-cmd suites | 278 | **PASS** | `mcp_server/tests/test_*.py` |
| Opt-in live Docker/lab tests (`NEUROPWN_LIVE_TESTS=1`) | 4 | **SKIPPED** (default offline run) | Previously verified in S3/S5 against Juice Shop; re-run in S8 with `-m docker` |
| MCP Inspector web UI (`npx.cmd @modelcontextprotocol/inspector`) | — | **NOT RUN HERE** | Verify locally using `docs/DEMO_RUNBOOK.md` |
| Burp Suite live bridge | — | **DEFERRED FOR MVP (`DEFERRED_MVP`)** | Formal decision in [burp_integration.md](burp_integration.md) and `mcp_server/integrations/burp/__init__.py`; `policies.json -> burp.enabled: false` |
| Non-Windows OS (Linux/macOS) | — | **NOT RUN HERE** | Host is Windows 10/11 + Docker Desktop |

---

## 3. Hardening Read-Through (MASTER S1–S12 File:Line Evidence)

| Rule | Control | Code Evidence (`file:line`) | Regression / Verification Test |
| :--- | :--- | :--- | :--- |
| **S1** | Default deny (scope & tool allowlist) | `mcp_server/core/scope_checker.py:341` (`ScopeChecker.check`), `mcp_server/core/policy_manager.py:69` (`check_tool_allowed`) | `test_security.py::test_cat1_*` |
| **S2** | No shell execution / typed argv only | `mcp_server/core/docker_runner.py:142` (`build_docker_command`), `mcp_server/core/tool_factory.py:508` (`normalize_inputs`) | `test_security.py::test_cat2_*`, `test_cat9_static_guards_*` |
| **S3** | Single mandatory 13-step pipeline | `mcp_server/core/execution_service.py:216` (`ExecutionService.execute`) | `test_execution_service.py`, `test_e2e.py` |
| **S4** | Control-plane isolation (human-only approvals, server-owned scope/engagement) | `mcp_server/core/approval_manager.py:33-120`, `scripts/approve.py:24-44`, `mcp_server/core/tool_factory.py:508` | `test_security.py::test_cat4_*`, `test_e2e.py` |
| **S5** | Untrusted output hygiene (ANSI/control strip, clipping, `untrusted_output: true`, fixed `notice`) | `mcp_server/core/result_normalizer.py:107` (`normalize_data`), `mcp_server/core/result_normalizer.py:181,225,287` | `test_security.py::test_cat7_*` |
| **S6** | Secret redaction across results, audit, evidence, and errors | `mcp_server/core/redaction.py:50` (`redact_text`), `mcp_server/core/audit_logger.py:37`, `mcp_server/core/artifact_manager.py:141,207,280` | `test_security.py::test_cat6_*`, `test_redaction.py` |
| **S7** | Stdio protocol integrity (no `print()` in server code; logs to `stderr`) | `mcp_server/main.py:53-70` (stderr logging), `mcp_server/core/server.py:281` (`run_stdio`) | `test_security.py::test_cat9_static_guards_*`, `test_e2e.py` |
| **S8** | Hardened containers (`--rm`, `--init`, `--pull never`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--tmpfs`, `--user`, `--network none` for offline) | `mcp_server/core/docker_runner.py:193-253` (`build_docker_command`) | `test_docker_command.py`, `test_security.py::test_cat9_*` |
| **S9** | Safe error surfaces (no stack traces or host paths) | `mcp_server/core/result_normalizer.py:122` (`sanitize_message`), `mcp_server/core/execution_service.py:270-276,636-656` | `test_security.py::test_cat8_*` |
| **S10** | Fail closed on missing/corrupt scope, policies, or manifests | `mcp_server/core/execution_service.py:267-276`, `mcp_server/core/manifest_validator.py:513-569` | `test_security.py::test_cat3_*`, `test_cat8_scope_corrupted_*` |
| **S11** | Canonical UTC ISO-8601 `Z` timestamps | `mcp_server/core/state_store.py:23` (`format_utc_iso`) | `test_state_store.py`, `test_contract_conformance.py` |
| **S12** | Safe artifact collection (reject `..`, hostile IDs, symlinks via `lstat` + `O_NOFOLLOW`) | `mcp_server/core/artifact_manager.py:57-64,155-255` (`collect_out_files`, `_read_regular_file`) | `test_security.py::test_cat6_hostile_artifact_ids_*`, `test_artifacts.py` |

---

## 4. Defects Found & Fixed in S7 (Regression Test Written First)

1. **`mcp_server/core/docker_runner.py` (`DockerRunner.run`, lines 518–546):**
   - *Defect:* When `proc.wait(...)` raised `(OSError, subprocess.SubprocessError)`, `proc.kill()` was skipped and `t_out.join()` / `t_err.join()` were bypassed, potentially leaking pipe-draining threads and open pipe handles.
   - *Fix:* Kill `proc` if still running on wait error and move `t_out.join(timeout=5.0)` / `t_err.join(timeout=5.0)` into a `finally:` block.
   - *Regression test:* `test_security.py::test_cat8_docker_runner_joins_drain_threads_on_wait_exception`.
2. **`mcp_server/core/redaction.py` (`_JWT_RE`, lines 45–47):**
   - *Defect:* Unsigned `alg: none` JWTs with an empty third segment (e.g., `eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.`) were not matched by `_JWT_RE`, allowing them to escape text redaction.
   - *Fix:* Extended `_JWT_RE` to redact both signed JWTs and unsigned trailing-dot JWTs.
   - *Regression test:* `test_security.py::test_cat6_secret_text_is_redacted[eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.]`.
3. **`scripts/approve.py` (`_load_scope_for_cli`, lines 24–39):**
   - *Defect:* Still called legacy `ScopeConfig.model_validate` directly and ignored `NEUROPWN_SCOPE_FILE`, causing `approve.py` to crash with a Pydantic `ValidationError` whenever the server used the team `scope.json` format (including `docs/scope_demo.json`).
   - *Fix:* Switched to `load_scope(...)` (S3 dual-format loader) and honored `NEUROPWN_SCOPE_FILE` before falling back to `config_dir/scope.json`.
   - *Regression test:* `test_e2e.py::test_e2e_full_mock_mcp_flow_with_real_approve_cli`.

---

## 5. Real `pytest -q` Output (Captured After Final S7 Code Fixes)

```text
...........................................s........s................... [ 17%]
.......................................................s................ [ 35%]
................................s....................................... [ 53%]
........................................................................ [ 70%]
........................................................................ [ 88%]
...............................................                          [100%]
403 passed, 4 skipped in 36.96s
```

---

## 6. How the User Verifies Remaining Items Locally

```powershell
# 1. Re-run offline lint and full suite
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\pytest.exe -q

# 2. Run opt-in live Docker tests (requires Docker Desktop running)
$env:NEUROPWN_LIVE_TESTS = "1"
.\.venv\Scripts\pytest.exe -m docker -ra
Remove-Item Env:NEUROPWN_LIVE_TESTS

# 3. Walk through interactive MCP Inspector + Juice Shop demo
# Follow docs/DEMO_RUNBOOK.md step by step.
```
