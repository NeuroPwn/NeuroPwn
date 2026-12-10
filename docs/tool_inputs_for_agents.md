# Tool Inputs for Agents

This guide documents the exact MCP tool arguments and output shapes for all 15 shipped External tools (`mcp_server/config/tools.jsonl`, V1–V16 — the authoritative source), generated from real `tools/list` output in `--mock` mode (`NEUROPWN_SCOPE_FILE=mcp_server/config/scope.example.json`).

Agents must emit **only** `{"tool": "...", "arguments": {...}}` with:
- **No** `approve` key (approvals are human-only and out-of-band)
- **No** `engagement_id` key (fixed by server `scope.json`)
- **No** raw CLI flags (safe defaults live inside server profiles)

---

## 1. Shipped External Tools (Verified via `tools/list`)

### `run_nmap`

- **Image:** `neuropwn/nmap:7.95-r1` (`docker/images/nmap/Dockerfile`, Alpine 3.21, Nmap 7.95, non-root `10001:10001`)
- **OPSEC:** `MODERATE` (`quick`, `basic`), `LOUD` (`full_tcp`)
- **Approval:**
  - `quick`, `basic`: none (unless `passive_first: true` blocks `MODERATE` tools prior to passive recon)
  - `full_tcp`: human approval required (`opsec: LOUD`, `approval: required`)
- **Profiles (`profile` input):**
  - `quick` *(default)*: Top 100 TCP ports, `-sT -Pn --open --top-ports 100 -T3 --max-rate <rate>` (no version detection, no NSE scripts)
  - `basic`: Chosen ports with `-sT -sV -Pn --open -p <ports> -T3 --max-rate <rate>` (no NSE scripts)
  - `full_tcp`: All 65535 TCP ports with `-sT -sV -Pn --open -p- -T3 --max-rate <rate>` (slow, `LOUD`, requires human approval)

| Argument | JSON Type | Required | Default | Allowed Values / Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `target` | `string` | Yes | — | Hostname or IP inside scope (`maxLength: 255`, no leading `-`, no whitespace) |
| `profile` | `string` | No | `"quick"` | Enum: `"quick"`, `"basic"`, `"full_tcp"` |
| `ports` | `string` | No | `"1-1000"` | Port list like `"80,443"` or `"1-1000"` (`maxLength: 1024`, used by `basic` only; checked against `scope.allowed_ports`) |

**Example call:**

```json
{"tool": "run_nmap", "arguments": {"target": "127.0.0.1", "profile": "basic", "ports": "80,443,3000"}}
```

**Result `data` shape (`nmap_data`):** `hosts[]` (`address`, `hostnames`, `status`, `ports[]` with `port`, `protocol`, `state`, `service`, `product`, `version`, `extrainfo`) and `summary` (`hosts_up`, `open_ports`).

---

### `run_curl`

- **Image:** `neuropwn/curl:8.14.1-r1` (`docker/images/curl/Dockerfile`, Alpine 3.21, `curl 8.14.1`, non-root `10001:10001`, `--max-redirs 0`, `--proto =http,https`)
- **OPSEC:** `MODERATE`
- **Approval:**
  - `GET`, `HEAD`, `OPTIONS`: none by default (unless listed in `scope.rules.blocked_http_methods_without_approval`)
  - `POST`, `PUT`, `PATCH`, `DELETE`: human approval required (`status: "approval_required"`)
- **Profiles (`method` input via `profile_alias: "method"`):**
  - Sending `"profile"` instead of `"method"` is rejected with `INVALID_INPUT`.
  - `HEAD` uses `-I` (headers only); all other methods use `-i -X <METHOD>`.

| Argument | JSON Type | Required | Default | Allowed Values / Constraints |
| :--- | :--- | :--- | :--- | :--- |
| `url` | `string` | Yes | — | Full in-scope `http://` or `https://` URL (`maxLength: 2048`, no credentials `user:pw@`, no whitespace) |
| `method` | `string` | No | `"GET"` | Enum: `"GET"`, `"HEAD"`, `"OPTIONS"`, `"POST"`, `"PUT"`, `"PATCH"`, `"DELETE"` |
| `headers` | `object` | No | — | Up to 10 headers; property names `^[A-Za-z0-9-]{1,40}$`; `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Expect`, `Proxy-Authorization` always refused (case-insensitive); values ≤ 2000 chars, no `\r`/`\n`/`\0`; secret values redacted |
| `body` | `string` | No | — | Request body (`maxLength: 10000`, no NUL); **rejected on `GET`, `HEAD`, `OPTIONS`** |
| `include_body` | `boolean` | No | `true` | If `false`, `data.body_excerpt` is `""` while `body_bytes` and `response_sha256` still reflect the captured body |
| `max_body_bytes` | `integer` | No | `20000` | `0..200000`; caps `data.body_excerpt` bytes (sets `body_truncated: true` if cut) |

**Example calls:**

```json
{"tool": "run_curl", "arguments": {"url": "http://localhost:3000/rest/products/search?q=apple", "method": "GET"}}
```

```json
{"tool": "run_curl", "arguments": {"url": "http://localhost:3000/api/Feedbacks", "method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{\"comment\":\"test\"}"}}
```

**Result `data` shape (`curl_data`):** `request_summary` (`method`, `url`), `status_code`, `response_headers` (lowercase keys, duplicates joined with `", "`, secret headers redacted as `"[REDACTED]"`), `body_excerpt`, `body_truncated`, `body_bytes`, `response_sha256`, `redirect_location` (`string | null`), plus top-level `evidence_file`.

---

### Built-in Diagnostic Tool: `neuropwn_status`

Takes `{}` (no arguments, `additionalProperties: false`). Returns server version, engagement ID, scope format, mock flag, enabled/allowed tools, warnings, scope summary (no secrets), and Docker/Burp health. Not an External pentest tool.

---

## 2. What an Agent Used to Write -> What to Send Now

| Old Raw CLI / Legacy Habit | New MCP Tool Call | Notes |
| :--- | :--- | :--- |
| `nmap -sT -sV -p 80,443 10.0.0.5` | `{"tool": "run_nmap", "arguments": {"target": "10.0.0.5", "profile": "basic", "ports": "80,443"}}` | No NSE scripting in `run_nmap` (it has no script option at all); NSE vulnerability checks belong to the shipped `run_nmap_vuln`. |
| `nmap -sT -sV -p- 10.0.0.5` | `{"tool": "run_nmap", "arguments": {"target": "10.0.0.5", "profile": "full_tcp"}}` | `LOUD`; returns `approval_required` until a human approves out-of-band. |
| `curl -sIL http://target/login` | `{"tool": "run_curl", "arguments": {"url": "http://target/login", "method": "HEAD"}}` | Redirects (`-L`) are never followed automatically; inspect `data.redirect_location` and issue a new scope-checked call if desired. |
| `curl -sS -X POST -H "Content-Type: application/json" -d '{"a":1}' http://target/api` | `{"tool": "run_curl", "arguments": {"url": "http://target/api", "method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{\"a\":1}"}}` | State-changing `POST` returns `approval_required` first; do not add `"approve": true`. |
| `{"tool": "run_nmap", "arguments": {"target": "127.0.0.1", "approve": true}}` | `{"tool": "run_nmap", "arguments": {"target": "127.0.0.1"}}` | Sending `approve` or `engagement_id` is always rejected with `INVALID_INPUT`. |

---

## 3. Implemented External Tools (Input Reference)

All 15 External tools below are implemented and appear in `tools/list` (`mcp_server/config/tools.jsonl`, V1–V16). Where `mcp_server/schemas/execution_request.json` still shows the original draft shapes, `tools.jsonl` is authoritative. Profiles are selected via `arguments.profile` (except `profile_alias` tools: `run_curl` and `run_sqlmap` select via `arguments.method`, and `run_nmap_vuln` selects via `arguments.script_set`) and default as noted (`run_httpx`: `probe`, `run_whatweb`: `quiet`, `run_ffuf`: `dir_discovery`, `run_cors_scan`: `basic`, `run_sqlmap`: `GET`, `run_nmap_vuln`: `safe_vuln`).

| Tool | Required Inputs | Optional Inputs & Defaults (from `execution_request.json`) | Notes |
| :--- | :--- | :--- | :--- |
| `run_dig` | `domain` (`host`) | `record_type`: enum `A\|AAAA\|MX\|NS\|TXT\|SOA\|ANY` (default `"ANY"`), `nameserver` (`host`) | `QUIET` passive DNS lookup |
| `run_whois` | `domain` (`host`) | *(none)* | `QUIET` passive WHOIS lookup |
| `run_subfinder` | `domain` (`host`) | *(none)* | `QUIET` passive subdomain discovery |
| `run_httpx` | `url` (`url`) | `profile`: enum `probe\|tech` (default `"probe"`) | **Single URL — not a `urls` array.** See `docs/examples/httpx/` |
| `run_whatweb` | `url` (`url`) | `profile`: enum `quiet\|standard` (default `"quiet"`) | Web fingerprinting |
| `run_nuclei` | `target` (full http(s) `url`, not a bare host) | `severity`: array of `info\|low\|medium\|high\|critical` (default `["critical","high"]`), `categories`: array of `cves\|vulnerabilities\|misconfigurations\|exposures\|default-logins\|takeovers` (default first 4), `timeout_s`: int `1..30` (default `10`), `retries`: int `0..2` (default `1`) | Bake templates into Docker image |
| `run_nmap_vuln` | `target` (`host`) | `ports` (`port_list`), `script_set`: enum `safe_vuln\|http_vuln\|ssl\|smb_vuln` (default `"safe_vuln"`), `host_timeout_s`: int `60..600` (default `300`) | Dedicated NSE vuln-script wrapper |
| `run_nikto` | `url` (`url`) | `timeout_s`: int `1..30` (default `10`) | Web server scanner |
| `run_ffuf` | `url` (`string`, must contain `FUZZ` unless `profile == "vhost"`) | `profile`: enum `dir_discovery\|param_discovery_get\|vhost` (default `"dir_discovery"`), `wordlist`: enum `common.txt\|directory-list-small.txt\|burp-parameter-names.txt\|subdomains-small.txt` (default `"common.txt"`), `match_codes` (default `[200,301,302,403]`), `filter_codes` (default `[404]`), `filter_size` (int ≥ 0), `filter_words` (int ≥ 0), `auto_calibrate` (bool, default `true`), `extensions` (up to 8 of `.bak\|.old\|.json\|.env\|.txt\|.zip\|.php\|.js`), `vhost_domain` (`host`, required when `profile == "vhost"`) | Bake wordlists into Docker image |
| `run_sqlmap` | `url` (`url`), `parameter` (`^[A-Za-z0-9_.\[\]-]{1,60}$`) | `method`: enum `GET\|POST` (default `"GET"`), `data` (`string`, max 2000, forbidden when `method == "GET"`), `timeout_s`: int `1..30` (default `10`), `retries`: int `0..2` (default `1`) | `LOUD` + human approval |
| `run_dalfox` | `url` (`url`) | `timeout_s`: int `1..30` (default `10`), `delay_ms`: int `0..2000` (default `100`) | XSS scanner |
| `run_cors_scan` | `url` (`url`) | `origin` (`^(null\|https?://...)$`), `profile`: enum `basic\|credentialed` (default `"basic"`) | CORS check |
| `run_jwt_scan` | `token` (`string`, JWT format, secret/redacted) | `checks`: array of `alg_none\|claims\|weak_secret\|kid_jku_anomalies` (default all 4) | Offline Docker tool (`network: "none"`, no target/URL required) |
