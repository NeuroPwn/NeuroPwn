# `run_httpx` Stranger-Test Example (Historical Scratch Reference)

This folder is an isolated scratch dry run proving that a teammate can add a Docker tool by following [docs/adding_new_tool.md](../../adding_new_tool.md) and [docs/templates/](../../templates/) with **zero edits to `mcp_server/core/`**.

> **Status note:** `run_httpx` has since been promoted into the shipped manifest (`mcp_server/config/tools.jsonl` and `mcp_server/config/scope.example.json`); this directory is retained as an isolated reference fixture tested by `mcp_server/tests/test_httpx_example.py`.

## Contract Gap Logged (`urls` array vs single `url`)

`mcp_server/schemas/execution_request.json` defines `args_run_httpx` with `urls` (an array of 1..50 unique `url` or `host` items). The current manifest engine only supports single `url` and single `target` inputs. Per project rules, this scratch example does **not** edit `mcp_server/core/` or hack around the schema; the gap and proposed smallest manifest extension (`InputType.URL_LIST` with per-item `ScopeChecker` validation) are logged in [docs/contract_issues.md](../../contract_issues.md).

## Files in This Scratch Folder

- `tools.jsonl` — single-line `run_httpx` manifest (`probe` and `tech` profiles, `ports_agnostic: true`, `jsonl` parser)
- `Dockerfile` — pinned non-root multi-stage Dockerfile for ProjectDiscovery `httpx`
- `policies.json` and `scope.example.json` (team format with `mcp` block) — isolated scratch config
- `fixtures/sample_output.jsonl` — sanitized JSONL output sample for the fake-Docker pipeline test
- `test_run_httpx.py` — copied directly from `docs/templates/test_new_tool.template.py`

## Verified Commands (Run Against This Scratch Config)

```powershell
$env:NEUROPWN_CONFIG_DIR = "docs\examples\httpx"
$env:NEUROPWN_SCOPE_FILE = "docs\examples\httpx\scope.example.json"
.\.venv\Scripts\python.exe -m mcp_server.main --check
.\.venv\Scripts\python.exe -m mcp_server.main --list-tools
Remove-Item Env:NEUROPWN_CONFIG_DIR
Remove-Item Env:NEUROPWN_SCOPE_FILE

.\.venv\Scripts\pytest.exe -ra docs/examples/httpx/test_run_httpx.py mcp_server/tests/test_httpx_example.py
```

- `--check`: passed (`policies.json valid`, `scope.example.json valid (format=team)`, `tools.jsonl clean (0 manifest issues)`).
- `--list-tools`: listed `neuropwn_status (builtin)` and `run_httpx (docker, opsec=MODERATE) [in-scope]`.
- `pytest`: 6 passed (manifest V1–V19, argv + hostile flag injection rejection, full `ExecutionService` pipeline with fake Docker executor + fixture, and real MCP stdio `--mock` discovery + call).

## Docker Build (Not Run Here)

The `httpx` container image build and live `httpx --version` check were **not run here** (this is a dry-run example for the tools owner). Before enabling `run_httpx` in the shipped config, the tools owner should verify the Go toolchain version and ProjectDiscovery `httpx` release tag, then build and verify:

```powershell
docker build -f docs/examples/httpx/Dockerfile -t neuropwn/httpx:1.13.0-r1 .
docker run --rm --entrypoint httpx neuropwn/httpx:1.13.0-r1 -version
```
