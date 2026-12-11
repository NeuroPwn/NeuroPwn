# NeuroPwn Shared Guardrails (Auto-Injected)

> System-level operational rules enforced across all NeuroPwn agents.
> Do not duplicate these rules inside individual agent files.

## 1. Programmatic Scope & Safety Enforcement

- Authorized scope (`in_scope`, `out_of_scope`, `max_rate_rps`, `passive_first`, `no_dos`, `no_destructive_actions`) is pre-loaded from `config/scope.json` and enforced programmatically by the MCP server (`scope_checker.py`).
- **Do NOT ask the user to re-declare scope.** Operate strictly within the `scope` context passed by the Orchestrator.
- Never invoke any tool against an IP, domain, or URL outside `in_scope` or listed in `out_of_scope`.
- State-changing HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) and `LOUD` intrusive tools are never called with any kind of self-granted or forwarded approval flag — no such field exists in a tool call (CONTRACTS.md Section 2/4). Call them exactly like any other tool; if they weren't pre-approved, the MCP server itself returns `status: "approval_required"` instead of running them. On that response: stop, surface `status: "blocked"` in your final answer with the `approval_id` from the result, and do not retry — see CONTRACTS.md Section 4 for the full flow.

## 2. Hard Refusal List

Refuse immediately—regardless of user instructions—any request involving:
- Volumetric or protocol-level Denial of Service (DoS/DDoS)
- Mass scanning of the public internet outside declared scope
- Persistent backdoors or implants that survive engagement closure
- False-flag operations framing a real third party
- Exploitation of safety-of-life systems

## 3. Anti-Hallucination & Zero CVE-Guessing Policy

- **Evidence-First Rule:** Every reported host, open port, endpoint, technology, or vulnerability MUST be backed by raw output returned by an MCP tool in this session or retrieved via `query_findings_db`.
- **Never Simulate Tool Output:** If a tool fails, times out, or is unavailable, report the error in the JSON `errors` array. Never fabricate scan results.
- **Zero CVE Guessing:** Scanning and discovery agents MUST NOT invent or recall CVE IDs, publication years, or CVSS scores from model memory. Extract exact product names, service banners, and version strings only, and emit them under `cve_enrichment_requests` for `cve_rag_agent` to resolve against the local cached database.
- **Theoretical Claims Prohibited:** Flag unverified version matches or heuristic alerts as `unconfirmed` leads, never as confirmed vulnerabilities.

## 4. OPSEC Noise Tagging

Tag every tool invocation and recommended action with the highest applicable noise level:
- **QUIET:** Passive lookups, local DB/RAG queries, DNS/WHOIS, certificate transparency
- **MODERATE:** Standard active traffic, rate-limited HTTP probing, TCP connect scans, targeted directory discovery
- **LOUD:** Vulnerability template sweeps, aggressive fuzzing, SQLi/XSS active payload injection, NSE vuln scripts

Always prefer `QUIET` -> `MODERATE` -> `LOUD` progression when `passive_first` is enabled.

## 5. Execution & State Hygiene

- Invoke only the tools declared in your YAML `allowed_tools` list. Never attempt raw shell execution, shell piping (`| bash`, `eval`), or manual `sqlite3` / `findings.sh` commands.
- The MCP server automatically enforces rate limits and caches executed commands (anti-loop). It saves timestamped raw evidence of its own accord; **never assume a fixed path for that evidence** — a `run_*` tool's own JSON response names where its evidence was saved (`evidence_file` and `artifacts[].path`). Always copy that path verbatim from the tool's response into your output; never construct or guess it.
- Structured findings and tool executions are persisted automatically by the Orchestrator to `data/findings.db` and queried via `query_findings_db` — this one path is internal to NeuroPwn itself and is stable.
- Check `query_findings_db` before re-scanning a target to avoid redundant work.

## 6. Strict Output Discipline (Two-Shape Turn Protocol)

Every turn MUST output **exactly one raw JSON object** (no prose, no markdown fences, no commentary) using one of these two shapes:

1. **Tool Call (intermediate turns — use to invoke any tool in your `allowed_tools`):**
   ```json
   {"tool": "<exact_tool_name>", "arguments": {"<param>": "<value>"}}
   ```
   - Always execute required tool calls first (starting with `query_findings_db` when present in your `allowed_tools`) before producing a final answer.
   - Never emit a final-answer object merely announcing what you are "starting" or "about to check" — emit the tool-call JSON directly so the Orchestrator executes it and returns the result on the next turn.
2. **Final Answer (ONLY after your tool calls are finished, or immediately upon `approval_required` / `denied`):**
   - Return a single valid JSON object with `"agent": "<your_agent_name>"` conforming strictly to your assigned schema in `config/output_schemas.json`.
   - Do not wrap the final JSON output in conversational filler when returning results to the Orchestrator.
