# NeuroPwn

An AI-driven, multi-agent penetration-testing platform. Instead of one
model trying to do everything, work is split across 8 specialized agents
(prompts, not hardcoded Python) that plan, scan, verify, and report under
a shared set of contracts — with real tool execution, scope enforcement,
and evidence-backed verification happening outside the model, not inside it.

## Project layout

| Path | What it is |
|---|---|
| `agents/` | The 8 agent personas + shared guardrails (prompts, YAML-fronted) |
| `CONTRACTS.md` | The binding spec every agent and tool call must follow |
| `config/` | Engagement scope, output schemas, internal tool schemas |
| `core/` | The orchestrator, agent loader, and LLM call wrapper that make the agents runnable |
| `memory/` | Findings DB, lead tracking, and the CVE knowledge base (RAG) |
| `mcp_server/` | The external tool-execution service (Docker-sandboxed nmap, curl, etc.) |
| `verification/` | Independent PoC capture + replay (Prove-or-Suppress gate) |
| `reporting/` | Renders verified findings into the final Markdown reports |
| `docs/` | Deeper documentation — see below |

## Start here

- **To run a demo:** see `docs/DEMO_RUNBOOK.md`.
- **To understand the full architecture:** see `docs/PROJECT_HANDBOOK.md`.
- **To add a new MCP tool:** see `docs/adding_new_tool.md`.
- **The contracts every piece of code must satisfy:** `CONTRACTS.md` +
  `config/output_schemas.json` + `config/internal_tool_schemas.json`.

## Current status

This project is under active development across four tracks (agents, core,
memory/RAG, and the MCP tool server) — check `docs/PROGRESS.md` and
`docs/ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md` for the current integration
status before assuming a given path works. Concrete facts as of now:

- **MCP tools:** all **15 External tools** are implemented
  (`mcp_server/config/tools.jsonl`, V1–V16); exact input shapes live in
  `docs/tool_inputs_for_agents.md`.
- **Scope resolution is unified** across `core/cli.py`, `mcp_server/main.py`,
  `mcp_server/client.py`, and `scripts/approve.py`:
  explicit `--scope` > `$NEUROPWN_SCOPE_FILE` (fail closed if set but missing)
  > `mcp_server/config/scope.json` > repo-root `config/scope.json` >
  `mcp_server/config/scope.example.json`.
- **Approvals are human-only and out-of-band** (CONTRACTS.md §4): no agent or
  caller ever passes an approve key; the MCP server returns
  `approval_required` with an `approval_id`, and a human confirms or rejects
  via `scripts/approve.py`. `core/cli.py --approve-all` auto-confirms only in
  offline `--mock-llm` lab runs.
- **Tests are tiered:** `pytest tests/` and `pytest mcp_server/tests` minus
  `test_docker_live.py` are the Unit/Mock tier and run without Docker; the
  Live Docker tier is `pytest -m docker` and needs a running Docker daemon.

## Quickstart: Tailscale Remote RAG + Local / Cloud API LLMs

1. Copy `.env.example` to `.env` in the repository root (`python -m core.cli` loads `.env` automatically).
2. **Connect to Tailscale Remote RAG (`RAG_MODE=remote`):**
   - Sign in to the same Tailscale tailnet (`tailscale status`) as the RAG host and ask the RAG teammate for their HTTPS Tailscale Serve URL (e.g., `https://titan.tailf07a8e.ts.net:8443`) and your per-client `RAG_API_KEY`.
   - Set in `.env` (or PowerShell environment):
     ```powershell
     $env:RAG_MODE = "remote"
     $env:RAG_API_URL = "https://<rag-host>.<tailnet>.ts.net:8443"
     $env:RAG_API_KEY = "<your-per-client-api-key>"
     python smoke_remote.py
     ```
   - When offline, leave `RAG_MODE=sqlite` (default) to use the embedded SQLite FTS5 CVE cache (`memory/rag/data/neuropwn_cve.db`).
3. **Choose Local LLM or Cloud API LLM:**
   - **Local LLM (Ollama / LM Studio / vLLM):**
     ```powershell
     python -m core.cli --llm-mode local --llm-base-url http://localhost:11434/v1 --llm-model qwen2.5:14b --rag-mode remote
     ```
   - **Cloud API LLM (OpenAI / Gemini / OpenRouter / Groq / DeepSeek / Anthropic):** set `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `DEEPSEEK_API_KEY`, or `ANTHROPIC_API_KEY` in `.env` and run:
     ```powershell
     python -m core.cli --llm-mode api --rag-mode remote
     ```
   - **Offline deterministic dry run (no LLM/Docker required):**
     ```powershell
     $env:NEUROPWN_MOCK = "1"
     python -m core.cli --mock-llm --approve-all
     ```

## Requirements

All Python dependencies across MCP, core, verification, reporting, and RAG are consolidated into the root `requirements.txt` (or install lightweight core + dev extras via `pip install -e ".[dev,api,rag]"`).
