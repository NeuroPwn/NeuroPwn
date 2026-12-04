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