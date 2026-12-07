# Adding a New External Tool (`run_<name>`)

This guide is for the **tools owner** adding the remaining External CLI tools (`run_dig`, `run_whois`, `run_subfinder`, `run_httpx`, `run_whatweb`, `run_nuclei`, `run_nmap_vuln`, `run_nikto`, `run_ffuf`, `run_sqlmap`, `run_dalfox`, `run_cors_scan`, `run_jwt_scan`).

Normal tool additions require **zero edits to `mcp_server/core/`**. You only touch:
- `docker/images/<tool>/Dockerfile`
- `mcp_server/config/tools.jsonl` (one JSON line)
- `mcp_server/tests/fixtures/...` (sanitized sample + mock fixture)
- `mcp_server/tests/test_run_<tool>.py`
- *(Only if the output format is genuinely new)* `mcp_server/parsers/<name>_parser.py` + registration in `mcp_server/parsers/__init__.py`

Also read [manifest_reference.md](manifest_reference.md), [docker_execution.md](docker_execution.md), [security_policies.md](security_policies.md), and [tool_inputs_for_agents.md](tool_inputs_for_agents.md).

---

## Quick Start (1-Command Scaffold)

Generate a scaffold (`Dockerfile`, mock fixture, unit test, and a **disabled** `enabled: false` `tools.jsonl` line) in one command:

```powershell
python scripts/new_tool.py --name whois --entrypoint whois --version 5.5.20 --opsec QUIET --input-type target --format text --register
```

*(Note: `LOUD` tools require an explicit tool-specific `--rate-flag`, e.g. `--rate-flag --max-rate`; the generator never guesses `-rl`.)* Then replace the scaffold `Dockerfile` with the real pinned install steps, verify `--version`, set `"enabled": true` in `tools.jsonl`, add `"run_<tool>"` to `scope.json -> mcp.allowed_tools`, build (`python scripts/build_images.py --only run_<tool>`), and run `python -m mcp_server.main --check`.

---

## Step 1 — Image Strategy & Dockerfile Rules

1. **One image per tool by default:** Put the Dockerfile at `docker/images/<tool>/Dockerfile`. Share an image only for tiny compatible utilities with a clear reason.
2. **Pin every version:** Pin the base image by digest (for example `alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`) and pin the tool binary/package version. Never use `:latest`.
3. **Non-root user:** Create and switch to `USER 10001:10001` with `WORKDIR /tmp`. The container runs with `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, and a writable `/tmp` tmpfs.
4. **No `ENTRYPOINT` in the Dockerfile:** The server always passes `--entrypoint <manifest.entrypoint>` at runtime.
5. **OCI version label:** Set `LABEL org.opencontainers.image.version="<version>"`.
6. **Bake data into the image (no host mounts):** Read-only host mounts for wordlists or templates are **not supported**. For tools like `run_nuclei` (templates) or `run_ffuf` (wordlists), **bake the pinned wordlists/templates directly into the image** during `docker build` (for example under `/opt/wordlists/` or `/opt/nuclei-templates/`) and reference those fixed container paths from manifest profiles.

Start from [docs/templates/Dockerfile.template](templates/Dockerfile.template).

---

## Step 2 — Build and Check the Image

The MCP server **never pulls images at runtime**. Build and verify locally first:

```powershell
.\.venv\Scripts\python.exe scripts/build_images.py --only run_<name>
.\.venv\Scripts\python.exe scripts/check_images.py
docker run --rm --entrypoint <binary> neuropwn/<name>:<version>-r1 --version
```

Record the real tool version returned by `--version` and match the image tag (`neuropwn/<name>:<version>-r1`) to it.

---

## Step 3 — Add One JSON Line to `mcp_server/config/tools.jsonl`

Start from [docs/templates/tool_manifest.template.jsonl](templates/tool_manifest.template.jsonl). Each tool is **one single-line JSON object**.

### Key Manifest Fields

| Field | Purpose |
| :--- | :--- |
| `schema_version` | Always `1`. |
| `name` | `run_<tool>` (lowercase letters, digits, underscores; must match `execution_request.json`). |
| `description` | Clear, short description telling the agent what the tool does and does **not** do. |
| `kind` | `"docker"` for all External CLI tools. |
| `enabled` | `true` when ready for use (`false` keeps it registered but blocked with `TOOL_DISABLED`). |
| `opsec` | Honest tier: `"QUIET"` (passive only: `run_dig`, `run_whois`, `run_subfinder`), `"MODERATE"` (active non-intrusive), or `"LOUD"` (noisy/heavy scanners — requires `{"rate": true}` by V13 and usually `approval: "required"`). |
| `approval` | `"none"` or `"required"`. Can be overridden per profile. |
| `destructive` | `false` or `true` (if `true`, V11 requires `approval: "required"`). |
| `ports_agnostic` | Set `true` for URL-based tools (like `run_curl`, `run_httpx`) that do **not** declare a `port_list` input, so `PolicyManager` does not require a `port_list` when `scope.allowed_ports` is set. `ScopeChecker` still enforces `allowed_ports` on every URL port! |
| `network` | Default `"default"` (uses `policies.docker.network_mode`). Set `"none"` for offline tools like `run_jwt_scan` (runs with `--network none`, skips scope check, waives V12). |
| `image` | Pinned `neuropwn/<name>:<version>-r1` (prefix allowed by `policies.allowed_image_prefixes`, never `:latest`, V2). |
| `entrypoint` | Exact binary name inside the image (e.g., `"nmap"`, `"curl"`, `"httpx"`). |
| `profile_alias` | Optional input name replacing `"profile"` in the MCP schema (for example `"method"` on `run_curl`). |
| `default_profile` | Required when `profiles` is used; must exist in `profiles` (V10). |
| `inputs` | Typed list of allowed agent arguments (see below). |
| `profiles` / `argv` | Exactly one of `profiles` or `argv` (V1). Profiles may override `opsec`, `approval`, `destructive`, `timeout_s`. |
| `output` | `{"mode": "stdout"|"file", "format": "json"|"jsonl"|"xml"|"text", "parser": "<registered>"}`. |
| `limits` | Must stay at or below `policies.json -> ceilings` (V6). |
| `capabilities` | Usually `[]`; must be subset of `policies.allowed_capabilities` (V7). |
| `image_build` | Relative path to the Dockerfile folder (e.g., `"docker/images/curl"`), used by `scripts/build_images.py`. |

### Input Types (`inputs[].type`)

- `target`: Hostname or IP checked by `ScopeChecker` (optional `allow_cidr: true`).
- `url`: Full `http://` or `https://` URL checked by `ScopeChecker` (no credentials, no whitespace).
- `port_list`: Port specification like `"80,443"` or `"1-1000"`, checked against `scope.allowed_ports`.
- `enum`: Single string from `values: [...]`.
- `enum_list`: Array of strings from `values: [...]` with `min_items`, `max_items`, `unique`.
- `int`: Bounded integer (`min` and `max` required by V14).
- `text`: Bounded string (`max_length`, optional compiled regex `pattern`).
- `bool`: Strict JSON boolean (may only be used in `when` conditions, V19, or marked `parser_only: true`).
- `headers`: JSON object of HTTP headers (max 10; forbidden transport headers refused; secrets redacted).
- `body`: Bounded string payload (`max_length`, no NUL; must immediately follow a `-` flag literal, V17).
- `parser_only: true`: Optional flag on an input consumed only by the parser (not placed in `argv`), exempted from V5.

### Argv Tokens

- `"--flag"` — static literal string (no whitespace or control chars, V4).
- `{"input": "target", "pin_ip": true}` — single value; `pin_ip` substitutes the DNS-resolved IP on `target` inputs.
- `{"input": "severity", "join": ","}` — joins an `enum_list` with a separator into one argv element.
- `{"each": "categories", "flag": "-t"}` — repeats `["-t", item]` for each element of an `enum_list` (V17, V18).
- `{"headers": "headers", "flag": "-H"}` — repeats `["-H", "Name: Value"]` for each entry in a `headers` input (V17, V18).
- `{"when": "body", "then": ["--data-raw", {"input": "body"}]}` — emits `then` only if the input is present (or `true` for `bool`).
- `{"rate": true}` — injects the effective `scope.max_rate_rps` integer (required on `LOUD` Docker profiles, V13).
- `{"output_path": true}` — injects `/out/result` when `output.mode == "file"`.

### Turning an Agent's "Safe Defaults" into Profiles

Never ask the LLM to remember safe CLI flags. Lock all safety flags inside the profile's `argv` and expose only high-level choices to the agent:
- Want safe nmap defaults? Put `"-sT", "-Pn", "--open", "-T3", "--max-rate", {"rate": true}, "-oX", "-"` inside `quick`/`basic`/`full_tcp` profiles and let the agent pick only `profile`, `target`, and optional `ports`.
- Want safe curl defaults? Put `"-sS", "-g", "--path-as-is", "--max-redirs", "0", "--max-time", "20", "--proto", "=http,https"` inside each HTTP method profile (`GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`) using `profile_alias: "method"`.

---

## Step 4 — Injection-Safety Rules (Plain Words)

1. **Never accept free-form flags** (never add an `args` or `flags` input).
2. **Never concatenate strings** into a shell command; Docker receives an argv list directly with no shell.
3. **Bind `body` and `headers` to flags:** Every `body` input must come right after a flag starting with `-` (e.g. `["--data-raw", {"input": "body"}]`), so a body starting with `-` cannot be parsed as a CLI option.
4. **Never add dangerous flags** to profiles (for example never `-L`/`--location`, `-K`, `--proxy`, `-o`, `-T`, or `-F` in `run_curl`; never arbitrary script paths in `run_nmap`).
5. **Test hostile inputs** (flag injection like `"-oN /tmp/pwn"`, shell metacharacters like `"127.0.0.1; id"`, CRLF headers, NUL bytes) in your unit test.

---

## Step 5 — Choose or Write a Parser

Prefer built-in parsers first (zero Python code):

| Parser | Compatible `output.format` | Output Shape |
| :--- | :--- | :--- |
| `json` | `json` | Parsed JSON object (wrapped in `{"value": ...}` if root is not a dict) |
| `jsonl` | `jsonl` | `{"items": [...], "count": N, "skipped_lines": M}` |
| `text` | `text` | `{"lines": [...], "line_count": N}` |
| `nmap_xml` | `xml` | Strict `NmapData` (`hosts`, `summary`) |
| `http_response` | `text` | Strict `CurlData` (`request_summary`, `status_code`, `response_headers`, `body_excerpt`, `body_truncated`, `body_bytes`, `response_sha256`, `redirect_location`) |

Only if a tool produces a genuinely custom format, copy [docs/templates/parser.template.py](templates/parser.template.py) to `mcp_server/parsers/<name>_parser.py`, register it in `PARSERS` and `FORMAT_COMPATIBILITY` in `mcp_server/parsers/__init__.py`, and add parser unit tests with sanitized fixtures.

---

## Step 6 — Fixtures

1. **Sanitized real output fixture:** Capture a real run against an authorized local lab target (like Juice Shop), scrub any sensitive values, and save under `mcp_server/tests/fixtures/<tool>/`.
2. **Mock fixture:** Copy [docs/templates/mock_fixture.template.json](templates/mock_fixture.template.json) to `mcp_server/tests/fixtures/mock/run_<name>.json`. Its top-level JSON must be `{"data": { ... }}` matching your parser's output.

---

## Step 7 — Scope Allowlist

Add `"run_<name>"` to `mcp.allowed_tools` in `mcp_server/config/scope.example.json` (and in `docs/scope_demo.json` if used in demos). For real engagements, only the human operator updates `scope.json -> mcp.allowed_tools`.

---

## Step 8 — Validate, Test, and Discover

Copy [docs/templates/test_new_tool.template.py](templates/test_new_tool.template.py) to `mcp_server/tests/test_run_<name>.py`, replace the placeholders, and run:

```powershell
.\.venv\Scripts\python.exe -m mcp_server.main --check
.\.venv\Scripts\python.exe -m mcp_server.main --list-tools
.\.venv\Scripts\pytest.exe -ra mcp_server/tests/test_run_<name>.py
.\.venv\Scripts\ruff.exe check .
```

---

## Step 9 — Test in `--mock`, Then Live on the Local Lab

1. Verify MCP stdio discovery and call in `--mock` mode (covered by `test_new_tool.template.py`).
2. Verify live container execution against an authorized local lab target only:

```powershell
$env:NEUROPWN_LIVE_TESTS = "1"
.\.venv\Scripts\pytest.exe -ra -m docker mcp_server/tests/test_run_<name>.py
Remove-Item Env:NEUROPWN_LIVE_TESTS
```

---

## Worked Examples (Shipped Tools)

### Worked Example 1: `run_nmap` (Host Scanner with XML Parser)
- **Dockerfile:** `docker/images/nmap/Dockerfile` — pinned `alpine:3.21` digest, `nmap 7.95`, `USER 10001:10001`, no `ENTRYPOINT`, tag `neuropwn/nmap:7.95-r1`.
- **Manifest (`mcp_server/config/tools.jsonl` line 4):**
  - `inputs`: `target` (`type: "target"`, required) and `ports` (`type: "port_list"`, default `"1-1000"`).
  - `profiles`: `quick` (default, `MODERATE`), `basic` (`MODERATE`, uses `ports`), `full_tcp` (`opsec: "LOUD"`, `approval: "required"`, `timeout_s: 900`).
  - `argv` uses `{"rate": true}` and `{"input": "target", "pin_ip": true}` to mitigate DNS rebinding.
  - `output`: `{"mode": "stdout", "format": "xml", "parser": "nmap_xml"}`.

### Worked Example 2: `run_curl` (HTTP Client with `profile_alias`, `headers`, `body`, `parser_only`)
- **Dockerfile:** `docker/images/curl/Dockerfile` — pinned `alpine:3.21` digest, `curl 8.14.1`, `USER 10001:10001`, no `ENTRYPOINT`, tag `neuropwn/curl:8.14.1-r1`.
- **Manifest (`mcp_server/config/tools.jsonl` line 5):**
  - `ports_agnostic: true` so scopes with `allowed_ports` do not demand a `port_list` input (URL port is still enforced by `ScopeChecker`).
  - `profile_alias: "method"`, `default_profile: "GET"`, 7 profiles (`GET`, `HEAD`, `OPTIONS` with no approval; `POST`, `PUT`, `PATCH`, `DELETE` with `approval: "required"` and `{"when": "body", "then": ["--data-raw", {"input": "body"}]}`).
  - `inputs`: `url`, `headers`, `body`, plus `include_body` (`bool`, `parser_only: true`) and `max_body_bytes` (`int`, `parser_only: true`).
  - `output`: `{"mode": "stdout", "format": "text", "parser": "http_response"}`.
  - Added with **zero edits to `mcp_server/core/`**.

---

## Stranger-Test Example: `run_httpx`

See [docs/examples/httpx/README.md](examples/httpx/README.md) for a complete, non-shipped scratch dry run following this guide and the templates (`tools.jsonl`, `Dockerfile`, `fixtures/`, `test_run_httpx.py`). Note the `urls` array gap logged in [docs/contract_issues.md](contract_issues.md).

---

## Common Mistakes (Exact Validator Messages V1–V19)

Copied directly from `mcp_server/core/manifest_validator.py`:

- **V1:** `docker tool must define exactly one of argv or profiles (V1)` — remove `argv` when using `profiles`.
- **V2:** `image tag 'latest' is forbidden: '...' (V2)` / `image '...' does not start with an allowed prefix (V2)` — always tag with `neuropwn/<tool>:<ver>-r1`.
- **V3:** `profile '...' references undeclared input '...' (V3)` / `uses pin_ip on non-target input '...' (V3)` / `uses output_path when output.mode is not 'file' (V3)`.
- **V4:** `profile '...' contains empty or unsafe literal '...' (V4)` — split flags into separate strings (`["-p", "80"]`, never `["-p 80"]`).
- **V5:** `input '...' is never used by any argv/profile (V5)` — use the input in argv/profiles, or mark it `"parser_only": true` if only the parser reads it.
- **V6:** `limits.<field>=<val> exceeds ceiling <max> (V6)` / `profile '...' timeout_s=<val> exceeds ceiling <max> (V6)` — stay within `policies.json -> ceilings`.
- **V7:** `capabilities [...] are not allowed by policy (V7)` — keep `"capabilities": []`.
- **V8:** `parser '...' is missing or incompatible with format '...' (V8)` — check `FORMAT_COMPATIBILITY` in `mcp_server/parsers/__init__.py`.
- **V9:** `duplicate tool name (first seen on line N) (V9)` / `exceeds maximum allowed tools (40) (V9)`.
- **V10:** `input name 'profile' is reserved (V10)` / `default_profile '...' not in profiles (V10)` / `profile_alias '...' collides with declared input (V10)`.
- **V11:** `destructive profile '...' requires approval='required' (V11)` — any `destructive: true` tool or profile must set `approval: "required"`.
- **V12:** `tool must declare at least one target or url input (V12)` / `profile '...' must use a target or url input for scope enforcement (V12)` — waived only for `network: "none"` offline Docker tools.
- **V13:** `LOUD profile '...' must include a {"rate": true} token (V13)` — every `LOUD` Docker tool/profile must bind the scope rate limit.
- **V14:** `int input '...' requires valid min <= max (V14)` / `enum input '...' requires non-empty values (V14)` / `text input '...' has invalid regex pattern (...) (V14)`.
- **V15:** `unknown or unregistered adapter '...' (V15)` — only applies to `host_adapter` tools.
- **V16:** A malformed JSON line or failing tool disables **that tool only** and prints its line number in `--check`.
- **V17:** `body input '...' must be immediately preceded by a literal token starting with '-' (V17)` / `'each' flag '...' must start with '-' (V17)` / `'headers' flag '...' must start with '-' (V17)` / `cannot use pin_ip on body input '...' (V17)`.
- **V18:** `'join' is only allowed on enum_list input ... (V18)` / `plain input token cannot reference enum_list input '...' (V18)` / `'each' is only allowed on enum_list input ... (V18)` / `'headers' token is only allowed on headers input ... (V18)`.
- **V19:** `bool input '...' may only appear in 'when' (V19)` — never pass a `bool` via `{"input": "..."}`.
