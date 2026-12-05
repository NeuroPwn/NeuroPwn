# External MCP Contracts (from the MCP team)

These two files are the MCP team's own schemas (TARGET CONTRACT v1, DRAFT —
not yet finalized/accepted), covering only the 15 external pentest tools
(run_dig, run_whois, ... run_jwt_scan). They are **real JSON Schema**
(draft 2020-12), unlike config/output_schemas.json's lightweight notation.

- `execution_request.json` — the exact shape every tool-call `arguments`
  object must match, keyed per-tool under `$defs`.
- `execution_result.json` — the exact shape every tool-call result takes,
  including the full `status` enum, the `evidence_file` + `artifacts` fields,
  and the `approval` object used for LOUD tools.

Internal tools (delegate_to_agent, query_findings_db, get_leads,
update_lead_status, cve_rag_search, capture_poc_bundle, verify_poc_bundle,
generate_reports) are explicitly NOT covered by these two files — see
config/internal_tool_schemas.json for those instead.

IMPORTANT — known gap not yet resolved (flagged, not yet fixed): several
agent prompts (agents/vuln_scanner_agent.md's run_nmap_vuln guidance,
agents/web_pentest_agent.md's run_ffuf/run_sqlmap guidance) currently
describe these tools in terms of raw CLI flags (e.g. "-sT -sV --script
safe,vuln", "-mc 200,301,302,403", "--batch --level 1 --risk 1"). The real
schemas in this folder take structured fields instead (e.g. run_nmap_vuln
takes `script_set`, an enum of safe_vuln/http_vuln/ssl/smb_vuln — not raw
flags at all; run_ffuf requires a `profile` enum and a `FUZZ` marker in the
URL; run_sqlmap requires a `parameter` field with no `--level`/`--risk`
concept). These agent files need a prose rewrite to match the real request
shape before core/orchestrator.py is wired up, or an LLM following the
current prose will emit tool calls that fail `additionalProperties: false`
validation. This was identified but not yet fixed as of this note.
