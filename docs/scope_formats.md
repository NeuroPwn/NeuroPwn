# Scope Formats (`scope.json`)

> Implements **Amendment A2** and the field part of **Amendment A6**.
> Loader: `mcp_server.core.models.load_scope(path)` / `load_scope_file(path)`.

NeuroPwn MCP Server accepts **two** `scope.json` formats automatically while keeping every internal security check identical and fail-closed:

1. **Team format** (detected by `"in_scope"`) — the shared project-wide `config/scope.json` used by the NeuroPwn agents and orchestrator, plus an optional strict `mcp` block for MCP-only controls.
2. **Legacy format** (detected by `"allowed_targets"`) — the original MCP-only `ScopeConfig` format (sample preserved at `mcp_server/tests/fixtures/scope_legacy.json`).

If a file contains **both** `"in_scope"` and `"allowed_targets"`, or **neither**, or is missing, invalid UTF-8 JSON, contains a UTF-8 BOM, or has a non-object top-level JSON value, loading fails closed with `SCOPE_CONFIG_ERROR` and the server remains alive.

---

## 1. Selecting the scope file (`NEUROPWN_SCOPE_FILE`)

- Set `NEUROPWN_SCOPE_FILE` to point directly at a scope file (absolute or relative to the repo root), for example `NEUROPWN_SCOPE_FILE=docs/scope_demo.json` or `NEUROPWN_SCOPE_FILE=../config/scope.json`.
- When `NEUROPWN_SCOPE_FILE` is unset, the server reads `<NEUROPWN_CONFIG_DIR>/scope.json` (default `mcp_server/config/scope.json`).
- `ExecutionService` and `neuropwn_status` re-read the scope file on **every** call so scope edits take effect immediately without restarting the server.

---

## 2. Team format → internal `ScopeConfig` mapping

Reference sample: [team_scope_sample.json](team_scope_sample.json).

| Team key | Internal `ScopeConfig` field | Rules & notes |
| :--- | :--- | :--- |
| `engagement` | `engagement_id` | Lower-cased; characters outside `[a-z0-9_-]` replaced with `-`; must match `^[a-z0-9][a-z0-9_-]{1,40}$`, else config error |
| `in_scope` | `allowed_targets` | Hostnames, `*.domain.tld` (≥ 2 labels), IPs, or CIDRs; entries with a URL scheme or port are reduced to their hostname with a warning |
| `out_of_scope` | `excluded_targets` | Always wins over allow; also permits TLD-level wildcards such as `*.gov` and `*.mil` |
| `rules.max_rate_rps` | `max_rate_rps` | Required strict integer ≥ 1 (booleans, strings, floats, zero, and negatives are rejected) |
| `rules.no_destructive_actions` | `no_destructive_actions` | Strict boolean (default `true`) |
| `rules.passive_first` | `passive_first` | Strict boolean (default `false`); semantics unchanged (see §5) |
| `rules.require_approval_for_opsec` | `approval.required_for_opsec` | List of `QUIET`, `MODERATE`, `LOUD` (default `["LOUD"]`); any other value is a config error |
| `rules.blocked_http_methods_without_approval` | `blocked_http_methods_without_approval` | Normalized to uppercase unique HTTP method names; default `["PUT", "DELETE", "PATCH"]` when omitted; enforced by policy in S4 |
| `mcp` (optional) | see §3 | Strict object; defaults fail closed (`allowed_tools: []`) |
| `target`, `rules.no_dos`, `rules.require_scope_check`, `rules.require_user_approval` | *(ignored)* | Accepted and logged once (`INFO`); see §4 |

---

## 3. Optional `mcp` block (strict)

The `mcp` block holds MCP-server-specific controls that do not exist in the team's base `config/scope.json`. Unknown keys inside `mcp` are a **config error**.

```json
"mcp": {
  "allowed_tools": ["run_nmap", "run_curl"],
  "allowed_ports": null,
  "allow_private_ips": false,
  "approval_ttl_seconds": 900
}
```

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `allowed_tools` | `list[str]` | `[]` | **Fail-closed:** if missing or empty, `tools/list` exposes only `neuropwn_status`, every tool call is denied with `TOOL_NOT_ALLOWED`, and `--check` / `neuropwn_status` emit `"scope has no mcp.allowed_tools: no tools are exposed"` |
| `allowed_ports` | `null \| list[str]` | `null` | Optional port allowlist (`"80"`, `"8000-8100"`, etc.); `null` means no port restriction beyond tool manifests |
| `allow_private_ips` | `bool` | `false` | Allows DNS-resolved private/loopback IPs not explicitly listed in `in_scope` |
| `approval_ttl_seconds` | `int` (`60..86400`) | `900` | Expiry window for out-of-band human approvals |

---

## 4. Ignored & unknown keys

- **Accepted-and-ignored keys** (`target`, `rules.no_dos`, `rules.require_scope_check`, `rules.require_user_approval`): the server always enforces scope checking, rate limits, and human approval rules regardless of what these flags say (for example, `require_scope_check: false` does **not** disable scope checks). They are accepted for compatibility with the team's file and logged in a single `INFO` line.
- **Unknown keys outside `mcp`** (top-level or inside `rules`): ignored so future team additions do not break the server, logged as a `WARNING`, and listed explicitly by `python -m mcp_server.main --check`.

---

## 5. `passive_first` note and `docs/scope_demo.json`

The team's shared `config/scope.json` sets `"passive_first": true`. Under NeuroPwn's policy semantics, when `passive_first` is `true`, **any `MODERATE` or `LOUD` tool is denied (`POLICY_DENIED`) until a `QUIET` tool has succeeded for that target**.

Because the MCP server currently ships only `run_nmap` (and `run_curl` in S5) — both `MODERATE` — and no `QUIET` tools (`run_dig`, `run_whois`, `run_subfinder`, `run_whatweb`) are registered yet:

- Using the team's `config/scope.json` with `passive_first: true` (even after adding `mcp.allowed_tools`) will deny `run_nmap` and `run_curl` with `POLICY_DENIED`.
- Both `python -m mcp_server.main --check` and `neuropwn_status` print a clear warning whenever `passive_first` is `true` and no enabled tool has `opsec == QUIET`.
- For local demos and testing, use [scope_demo.json](scope_demo.json) (same as the team sample, with `"passive_first": false` and `mcp.allowed_tools: ["run_nmap", "run_curl"]`):
  ```powershell
  $env:NEUROPWN_SCOPE_FILE = "docs/scope_demo.json"
  python -m mcp_server.main --check
  ```
- **Important:** set `passive_first` back to `true` when `QUIET` tools exist.
