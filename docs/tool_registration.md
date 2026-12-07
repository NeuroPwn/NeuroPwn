# Tool registration and discovery

Docker tools are loaded from one JSON object per line in `mcp_server/config/tools.jsonl`; no Python registration is needed. `manifest_loader.py` parses each line and `manifest_validator.py` applies V1–V16. Invalid lines disable only that tool and show their line number. Host adapters must be registered explicitly in `mcp_server/integrations/__init__.py`; Burp is not currently registered because Phase 0 is incomplete.

Discovery exposes built-in `neuropwn_status` plus enabled manifest tools whose names appear in the current `scope.json -> allowed_tools`. `--list-tools` shows enabled tools and scope filtering. `--check` validates policy, scope/example, and manifest but does not probe Docker or Burp. Agent-specific filtering is currently the orchestrator's responsibility; server scope is global.

To add a CLI tool, follow [adding_new_tool.md](adding_new_tool.md). Never add an agent-provided arbitrary executable, flag, image, or path.