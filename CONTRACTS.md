# NeuroPwn System Contracts

## 1. Universal Agent YAML Frontmatter Standard

Every file under `NeuroPwn/agents/` (except `_shared_guardrails.md`) MUST start with this exact YAML schema. `core/agent_loader.py` parses this block and auto-appends `_shared_guardrails.md` to the system prompt.

```yaml
---
name: <agent_name>
role: orchestrator | subagent
description: >-
  <Concise Operator by decide delegate description routing to used when>
allowed_tools:
  - <exact_mcp_tool_name>
temperature: 0.1
max_iterations: 8
output_schema: <schema_key_from_config/output_schemas.json>
---
```

## 2. Tool Invocation Format

Every agent turn is **exactly one JSON object and nothing else** — no prose before
or after it. `core/orchestrator.py` tells the two shapes apart by their keys, so
neither needs a wrapper `"type"` field:

- **A tool call** is a JSON object with exactly these top-level keys:
  ```json
  {
    "tool": "<exact_mcp_tool_name>",
    "arguments": { "...": "..." }
  }
  ```
  This is the format `cve_rag_agent` already uses (see `agents/cve_rag_agent.md`
  section 4) — every other agent follows it identically, for every tool in its
  own `allowed_tools` list, including the shared tools (`query_findings_db`,
  `get_leads`, `update_lead_status`, `delegate_to_agent`). `tool` MUST be one of
  the agent's own `allowed_tools` — never a tool belonging to another agent.

- **A final answer** is a JSON object matching the agent's own schema in
  `config/output_schemas.json` (identifiable by its required `agent` key).

The Orchestrator appends the tool's result as the next message and the agent
continues from there. An agent that emits anything other than one of these two
shapes (free text, markdown, multiple JSON objects) has its turn rejected by
`core/agent_loader.py` and is re-prompted once with the parse error before the
turn counts as a hard failure.

## 3. Turn Loop & Iteration Discipline

- Each tool call consumes one iteration toward the agent's `max_iterations`.
  Subagents like `cve_rag_agent` are expected to resolve in 1; scanning agents
  (`recon_agent`, `vuln_scanner_agent`, `web_pentest_agent`, `api_security_agent`)
  budget `max_iterations` across their multi-step workflow (state check →
  active probing → targeted checks → final answer).
- An agent MUST call `query_findings_db` (and `get_leads`, where allowed) before
  its first active tool call, per `_shared_guardrails.md` section 5.
- If `max_iterations` is reached without a final answer, the Orchestrator
  appends a forced instruction — `"This is your final turn. Return your final
  answer now, using only evidence already gathered."` — and accepts whatever
  final-answer JSON comes back, or marks the delegation `status: "blocked"`
  if the agent still fails to produce one.

## 4. Approval Flow for `LOUD` Tools

- A tool tagged `LOUD` (see `_shared_guardrails.md` section 4) may only be
  called with `"approve": true` inside its `arguments`. An agent must never
  set this itself from its own judgment.
- Approval is granted top-down: the Operator receives it from the user (or
  pre-authorizes it via `scope.json`'s `require_approval_for_opsec`), and
  passes `"approve": true` down into the `context` of the `delegate_to_agent`
  call for that task. A subagent then simply forwards that same flag into its
  own tool call's `arguments`.
- If a subagent determines a `LOUD` tool is needed but was not granted
  `approve: true` in its delegated context, it must NOT call the tool. Instead
  it returns a final answer with `status: "blocked"` and an entry in `errors`
  naming the tool and why approval is needed, so the Operator can re-delegate
  once the user approves.