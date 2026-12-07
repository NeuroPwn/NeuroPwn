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
memory/RAG, and the MCP tool server). Not everything is wired end-to-end
yet — check `docs/PROGRESS.md` and `docs/ORCHESTRATOR_TEAM_INTEGRATION_STEPS.md`
for the current integration status before assuming a given path works.

## Requirements

Dependencies are split by component rather than one flat file — see
`requirements.txt` at the root for which file to install for your track.
