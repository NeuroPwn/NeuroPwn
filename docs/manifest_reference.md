# Tool Manifest Reference

> Status: Updated through **S4** (Amendments **A3, A4, A5, A6**) — `core/models.py`, `core/manifest_loader.py`, `core/manifest_validator.py`, `core/tool_factory.py`, `core/policy_manager.py`, `core/docker_runner.py`.
> Generated JSON Schema: [tool_manifest.json](../mcp_server/schemas/tool_manifest.json).

## 1. File Format (`mcp_server/config/tools.jsonl`)

- Each non-empty, non-`#` line is **one complete JSON object** (`JSON Lines`). UTF-8 BOM and `\r\n` line endings are supported.
- Every entry must include `"schema_version": 1`.
- Unknown keys are rejected (`extra="forbid"`).

## 2. Common Fields

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `schema_version` | `1` | Yes | Must equal `1`. |
| `name` | `str` | Yes | `^[a-z][a-z0-9_]{2,40}$`, unique across manifest. Exposed as MCP tool name (`run_<tool>` for External CLI tools). |
| `description` | `str` | Yes | 10–500 chars for the LLM: what it does, when to use, what it is not for. |
| `kind` | `"docker"` \| `"host_adapter"` | Yes | Execution backend. |
| `enabled` | `bool` | No (default `true`) | Disabled tools are never exposed or executable. |
| `opsec` | `"QUIET"` \| `"MODERATE"` \| `"LOUD"` | Yes | Operational noise level. |
| `approval` | `"none"` \| `"required"` | No (default `"none"`) | Whether human approval via `scripts/approve.py` is mandatory. |
| `destructive` | `bool` | No (default `false`) | Blocked if `scope.no_destructive_actions` is true; requires `approval: "required"`. |
| `ports_agnostic` | `bool` | No (default `false`) | `true` only for tools that never touch ports (e.g., DNS-only). |
| `inputs` | `list[InputDef]` | Yes | Non-empty list of typed inputs (see section 4). |

## 3. Kind-Specific Fields

### `kind: "docker"`

| Field | Required | Notes |
| :--- | :--- | :--- |
| `image` | Yes | Must include non-`latest` tag (`neuropwn/<name>:<tag>`), matching `policies.allowed_image_prefixes`. |
| `entrypoint` | Yes | Binary name inside container (single token, no whitespace). |
| `argv` OR `profiles` | Exactly one | Cannot set both or neither. Profile names match `^[A-Za-z][A-Za-z0-9_]{0,30}$` (uppercase HTTP methods like `GET`, `POST` allowed). |
| `default_profile` | With `profiles` | Must match a key in `profiles`. |
| `profile_alias` | No | Optional alias (`^[a-z][a-z0-9_]{1,30}$`, e.g. `"method"`) replacing `"profile"` in the MCP input schema and caller arguments. Requires `profiles`; must not collide with any declared input. Calling with `"profile"` when `profile_alias` is set returns `INVALID_INPUT`. Internally still recorded as `metadata.profile` and fingerprint key `"profile"`. When `profile_alias == "method"`, `PolicyManager` also requires human approval if the chosen method (upper-cased) is in `scope.blocked_http_methods_without_approval` (Amendment A6). |
| `network` | No (default `"bridge"`) | `"bridge"` or `"none"`. When `"none"`: Docker runs with `--network none` (overrides `policies.docker.network_mode`, even `"host"`), V12 is waived (no `target`/`url` required), and target-dependent pipeline steps (scope check, `passive_first`, `allowed_ports` check) are skipped while `allowed_tools`, policy, approval, dedup, rate/concurrency, redaction, and audit still run (Amendment A5). |
| `output` | Yes | `{mode: "stdout"\|"file", format: "xml"\|"json"\|"jsonl"\|"text", parser: "<name>", file_name?: "..."}`. `file_name` required iff `mode == "file"`. |
| `limits` | No | `{timeout_s?, memory_mb?, cpus?, pids?, max_output_bytes?}` bounded by `policies.ceilings`. |
| `capabilities` | No (default `[]`) | Subset of `policies.allowed_capabilities`. |
| `success_exit_codes` | No (default `[0]`) | Exit codes considered successful. |
| `image_build` | No | Relative path to Dockerfile directory (e.g., `docker/images/nmap`). |

### `kind: "host_adapter"`

| Field | Required | Notes |
| :--- | :--- | :--- |
| `adapter` | Yes | Adapter name registered in `integrations/__init__.py` (e.g., `"burp"`). |
| `operation` | Yes | Operation identifier handled by the adapter. |
| `limits` | No | Optional `timeout_s` only. |

## 4. `InputDef` Fields & Types

Name regex: `^[a-z][a-z0-9_]{1,30}$`, must not be `"profile"`. Optional `parser_only: true` marks inputs consumed only by the parser (`ParseContext.inputs`) rather than `argv` (exempt from V5).

Exact JSON types are enforced (`true` is not `"true"`, `200` is not `"200"`, `true` is not `1`):

- `target`: Bare hostname or IP (`allow_cidr: true` permits CIDR). Cannot start with `-`.
- `url`: Full `http://` or `https://` URL without userinfo. Cannot start with `-`.
- `port_list`: Ports/ranges (`80`, `80,443`, `1-1000`, `<=100` items, `1..65535`). Normalized sorted unique.
- `int`: Strict integer (`min` and `max` mandatory; booleans rejected).
- `enum`: One of string `values` (`values` mandatory; enum members may start with `-`).
- `text`: Bounded ASCII text (`max_length` default `100`, `pattern` regex). Cannot start with `-`.
- `enum_list` **(A3)**: JSON array of strings or ints matching `values` (`values` required, `<= 50` items, exact type match). Fields: `min_items` (default `1`), `max_items` (default `len(values)`), `unique` (default `true`). Normalized to the order of `values` for deterministic fingerprints.
- `bool` **(A3)**: Strict JSON boolean; default allowed. May only appear inside `when` (V19) unless `parser_only: true`.
- `headers` **(A3)**: JSON object (`<= 10` headers). Key regex `^[A-Za-z0-9-]{1,40}$`; forbidden case-insensitively: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Expect`, `Proxy-Authorization`; duplicate names differing only by case are rejected. Values: strings `<= 2000` chars with no `\r`, `\n`, or `\x00`. Redacted in audit, approvals, results, and evidence for sensitive names (`authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-api-key`, or any name containing `token`, `secret`, `key`, `pass`). Canonicalized as sorted `[lower_name, value]` pairs for fingerprints.
- `body` **(A3)**: String up to `max_length` (default `10000`), no `\x00`. Leading `-` is permitted because V17 guarantees a preceding `-` literal flag. Redacted with text patterns in audit, approvals, results, and evidence.

## 5. `argv` Template Tokens (MASTER 5.2 + A3)

- String literal: trusted, non-empty, no whitespace/control chars.
- `{"input": "<name>"}` or `{"input": "<name>", "pin_ip": true}` (`pin_ip` valid on `target` only).
- `{"input": "<enum_list_name>", "join": ","}` **(A3)**: joins canonical `enum_list` items with separator into one argv element.
- `{"each": "<enum_list_name>", "flag": "-mc"}` **(A3)**: emits `[flag, str(item)]` pairs for each item in the `enum_list`.
- `{"headers": "<headers_name>", "flag": "-H"}` **(A3)**: emits `[flag, "Name: value"]` pairs for each header (preserving original header name casing).
- `{"when": "<input_name>", "then": [tokens]}`: conditional inclusion (for `bool`, included only when `true`; for other types, when non-empty/non-null). `then` supports literals, `input`, `each`, and `headers` (no nested `when`).
- `{"rate": true}`: required on `LOUD` Docker tools/profiles; expands to effective integer rate.
- `{"output_path": true}`: valid only when `output.mode == "file"`; expands to `/out/<file_name>`.

## 6. Semantic Validation Rules (V1–V19)

- **V1:** `docker` requires exactly one of `argv`/`profiles`; `host_adapter` forbids both and requires `adapter` + `operation`.
- **V2:** Image starts with an allowed prefix (`policies.allowed_image_prefixes`), has a tag, and tag `!= latest`.
- **V3:** Every `input`/`each`/`headers`/`when` references a declared input; `pin_ip` only on `target`; `output_path` only when `output.mode == "file"`.
- **V4:** All `argv` literals and `each`/`headers` flags are non-empty with no whitespace or control characters.
- **V5:** Every declared non-`parser_only` input is referenced by at least one `argv`/profile (no dead inputs).
- **V6:** Tool `limits` and profile `timeout_s` do not exceed `policies.ceilings`.
- **V7:** Tool `capabilities` are a subset of `policies.allowed_capabilities`.
- **V8:** `output.parser` exists in the parser registry/compatibility table and matches `output.format`.
- **V9:** Tool names are unique across `tools.jsonl`; maximum 40 valid tools.
- **V10:** Input names are unique and `!= "profile"`; `default_profile` exists in `profiles`; `profile_alias` requires `profiles` and cannot collide with an input name.
- **V11:** `destructive: true` (tool or profile) requires `approval: "required"`.
- **V12:** Every `argv`/profile (and every `host_adapter` tool) uses at least one `target` or `url` input — **waived for Docker tools with `network: "none"`**.
- **V13:** `opsec: "LOUD"` (tool or profile) on Docker tools requires `{"rate": true}` in `argv`.
- **V14:** `int` inputs define `min <= max`; `enum`/`enum_list` define valid `values`; `text` regex `pattern` compiles.
- **V15:** `host_adapter` tools reference an adapter registered in `integrations/__init__.py` (`ADAPTERS`).
- **V16:** Any bad line disables only that tool, reporting line number, tool name, and rule code without aborting valid tools.
- **V17 (A3):** Any `{"input": "<body>"}` token must be immediately preceded by a literal starting with `-`; `each.flag` and `headers.flag` must start with `-`; `pin_ip` is forbidden on `headers`/`body`.
- **V18 (A3):** `join` and `each` are valid only on `enum_list`; `headers` token is valid only on `headers`; plain `{"input": ...}` without `join` is forbidden on `enum_list` and `headers`.
- **V19 (A3):** `bool` inputs may only appear as a `when` condition (unless `parser_only: true`).

## 7. Complete Examples

### Example 1: Shipped Docker Tool (`run_nmap`)

```json
{"schema_version":1,"name":"run_nmap","description":"Scan ONE in-scope host or IP for open TCP ports and service versions using nmap (TCP connect scan, no NSE scripts). Use profile quick for a fast first look, basic for chosen ports with versions. Not a vulnerability scanner.","kind":"docker","enabled":true,"opsec":"MODERATE","approval":"none","destructive":false,"image":"neuropwn/nmap:7.95-r1","entrypoint":"nmap","inputs":[{"name":"target","type":"target","description":"Hostname or IP inside scope","required":true},{"name":"ports","type":"port_list","description":"Ports like 80,443 or 1-1000. Used by profile basic only","required":false,"default":"1-1000"}],"profiles":{"quick":{"description":"Top 100 TCP ports, no version detection","argv":["-sT","-Pn","--open","--top-ports","100","-T3","--max-rate",{"rate":true},"-oX","-",{"input":"target","pin_ip":true}]},"basic":{"description":"Chosen ports with service version detection","argv":["-sT","-sV","-Pn","--open","-p",{"input":"ports"},"-T3","--max-rate",{"rate":true},"-oX","-",{"input":"target","pin_ip":true}]},"full_tcp":{"description":"All 65535 TCP ports with versions. Slow and noisy.","opsec":"LOUD","approval":"required","timeout_s":900,"argv":["-sT","-sV","-Pn","--open","-p-","-T3","--max-rate",{"rate":true},"-oX","-",{"input":"target","pin_ip":true}]}},"default_profile":"quick","output":{"mode":"stdout","format":"xml","parser":"nmap_xml"},"limits":{"timeout_s":300},"image_build":"docker/images/nmap"}
```

### Example 2: `profile_alias`, `headers`, `body`, `bool`, and A6 Method Approval (illustrative)

```json
{"schema_version":1,"name":"example_http","description":"Send ONE bounded HTTP request with method profiles, safe headers, and optional body.","kind":"docker","enabled":true,"opsec":"MODERATE","approval":"none","destructive":false,"image":"neuropwn/curl:8.14.1-r1","entrypoint":"curl","profile_alias":"method","default_profile":"GET","inputs":[{"name":"url","type":"url","description":"In-scope HTTP/HTTPS URL","required":true},{"name":"headers","type":"headers","description":"Custom headers (secrets redacted)"},{"name":"body","type":"body","max_length":10000,"description":"Request body (write methods only)"},{"name":"include_body","type":"bool","default":true,"parser_only":true,"description":"Include response body excerpt"}],"profiles":{"GET":{"description":"Read-only GET request","argv":["-sS","-i","-X","GET",{"headers":"headers","flag":"-H"},{"input":"url"}]},"POST":{"description":"Write POST request","approval":"required","argv":["-sS","-i","-X","POST",{"headers":"headers","flag":"-H"},{"when":"body","then":["--data-raw",{"input":"body"}]},{"input":"url"}]}},"output":{"mode":"stdout","format":"text","parser":"text"}}
```

### Example 3: `enum_list` (`join` + `each`) and `bool` in `when` (illustrative)

```json
{"schema_version":1,"name":"example_scanner","description":"Demonstrate enum_list join/each tokens and bool flag gating.","kind":"docker","enabled":true,"opsec":"MODERATE","image":"neuropwn/scanner:1.0","entrypoint":"scanner","inputs":[{"name":"url","type":"url","description":"In-scope URL","required":true},{"name":"severity","type":"enum_list","values":["info","low","medium","high","critical"],"default":["critical","high"],"description":"Severity filter"},{"name":"match_codes","type":"enum_list","values":[200,301,302,403],"description":"HTTP status codes"},{"name":"auto_calibrate","type":"bool","default":true,"description":"Auto-calibrate noise filter"}],"argv":["-s",{"input":"severity","join":","},{"when":"match_codes","then":[{"each":"match_codes","flag":"-mc"}]},{"when":"auto_calibrate","then":["-ac"]},{"input":"url"}],"output":{"mode":"stdout","format":"json","parser":"json"}}
```

### Example 4: Offline Tool (`network: "none"`, V12 waived — illustrative)

```json
{"schema_version":1,"name":"example_jwt_offline","description":"Analyze a JWT completely offline inside a --network none container.","kind":"docker","enabled":true,"opsec":"QUIET","network":"none","image":"neuropwn/jwt:1.0","entrypoint":"jwttool","inputs":[{"name":"token","type":"text","max_length":8000,"description":"JWT string (redacted in logs/evidence)","required":true},{"name":"checks","type":"enum_list","values":["alg_none","claims","weak_secret"],"default":["alg_none","claims"],"description":"Checks to run"}],"argv":["--token",{"input":"token"},"--checks",{"input":"checks","join":","}],"output":{"mode":"stdout","format":"json","parser":"json"}}
```
