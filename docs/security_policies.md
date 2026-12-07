# Security Policies & Controls

> Status: S1–S7 implemented and verified (both `run_nmap` and `run_curl` shipped; 9-category security suite and full MCP stdio E2E flow passing). Burp Suite bridge is optional and disabled by default (`policies.json -> burp.enabled: false`).

## 1. Non-Negotiable Security Rules (S1–S12)

- **S1 — Default Deny:** Anything not explicitly allowed by `scope.json` and `policies.json` is denied.
- **S2 — No Shell Execution:** Never invoke `shell=True`. Commands are constructed solely from validated `argv` arrays; the LLM supplies typed inputs only, never raw CLI flags.
- **S3 — Single Mandatory Pipeline:** Every execution (Docker CLI or Burp bridge) traverses the full validation, scope, policy, approval, rate-limit, normalization, redaction, and audit pipeline.
- **S4 — Control Plane Isolation:** The LLM cannot modify `scope.json`, `policies.json`, `tools.jsonl`, `engagement_id`, or approvals.
- **S5 — Untrusted Output Handling:** External tool outputs are untrusted data, never instructions. Strip ANSI/control characters, clip strings (`response.max_string_chars`), cap lists (`response.max_items`), set `metadata.untrusted_output: true`, and include the fixed warning notice.
- **S6 — Secret Redaction:** Cookies, tokens, `Authorization`, `Proxy-Authorization`, passwords, API keys, and JWT-looking strings are redacted with `[REDACTED]` across audit logs, results JSON, and stored text evidence via `core/redaction.py`.
- **S7 — Stdio Protocol Integrity:** `stdout` belongs exclusively to the MCP JSON-RPC protocol. Never use `print()` inside `mcp_server/`; log only to `stderr` or files.
- **S8 — Hardened Containers:** Ephemeral containers run with `--rm`, `--init`, `--pull never`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, `--tmpfs /tmp:rw,nosuid,size=64m`, `--memory`, `--cpus`, `--pids-limit`, non-root user, and never mount `docker.sock`, `--privileged`, host env vars, or arbitrary host paths.
- **S9 — Safe Error Surfaces:** Returned `ErrorInfo` and `ScopeDenied`/`PolicyDenied` messages remain short and safe, never exposing stack traces or host filesystem paths.
- **S10 — Fail Closed:** Invalid `scope.json`, `policies.json`, or manifest entries deny execution (`SCOPE_CONFIG_ERROR`) or disable the offending tool.
- **S11 — Canonical UTC Timestamps:** All timestamps use UTC ISO-8601 ending in `Z`.
- **S12 — Safe Artifact Collection:** Never follow symlinks or non-regular files when reading container `/out` artifacts.

## 2. Scope Semantics (`core/scope_checker.py`)

- **Syntax Validation (`parse_target`, `parse_url`):**
  - Rejects non-strings, empty strings, host length `> 255`, URL length `> 2048`, whitespace/control chars, backslashes, leading `-`, non-ASCII characters, URL userinfo (`@`), schemes other than `http`/`https`, invalid/out-of-range ports, bare `host:port` or paths in targets, CIDR when `allow_cidr=False`, and non-canonical numeric/octal/hex IPv4 tricks (`2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1`).
  - Only canonical dotted-quad IPv4 or valid IPv6 addresses count as IP literals; hostnames are validated by RFC label boundaries (`^(?!-)[a-z0-9-]{1,63}(?<!-)$`, max 253 chars, trailing dot stripped, lower-cased).
- **Target & IP Rules (`ScopeChecker.check`):**
  - `excluded_targets` always wins over `allowed_targets` (for exact hostnames, `*.domain` wildcards, IPs, and CIDRs).
  - Wildcard `*.domain` matches subdomains strictly by label boundary and never matches the apex domain or lookalike suffixes (`a.example.com.evil.com`).
  - Direct IP targets must be covered by an explicit IP or CIDR in `allowed_targets`.
  - IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are unmapped to canonical IPv4 before all exclusion, inclusion, and range checks.
  - Hostnames are resolved via `default_resolver` (`socket.getaddrinfo` in a daemon thread with a 5 s timeout); unresolvable hosts are denied (`SCOPE_DENIED`).
  - Every resolved IP must pass checks: excluded nets fail; explicit allowed nets pass; link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified, and reserved ranges are always denied unless explicitly covered by an allowed net; private/loopback IPs require `allow_private_ips: true` or an explicit allowed net.
  - CIDR targets must be a strict subnet of an allowed net and must not overlap any excluded net.
- **Ports & URL Ports (`ScopeChecker.check_ports`):**
  - When `allowed_ports` is `null`, any valid port list (`1..65535`, `<= 100` items, ascending ranges) is normalized (sorted unique).
  - When `allowed_ports` is configured, every requested port (and every `http`/`https` URL's explicit or default `80`/`443` port) must fall inside `allowed_ports`, otherwise `ScopeDenied(PORT_DENIED)`.
- **Known DNS Limitation & `pin_ip` / `--resolve` Mitigation:**
  - DNS records may change between `ScopeChecker.check(...)` and actual tool execution (TOCTOU / DNS rebinding risk).
  - Host tools (`run_nmap`) mitigate this via `{"input": "<name>", "pin_ip": true}`, which substitutes the single validated IP directly into `argv` (rejecting multi-IP hosts with `PolicyDenied`).
  - URL-based `run_curl` mitigates this via `--resolve <host>:<port>:<ip>` injected from the single validated `ScopeDecision` IP (preserving the original HTTP `Host` header and TLS SNI, and failing closed on multi-IP DNS answers). All resolved IPs are also persisted to `AuditRecord.resolved_ips`.

## 3. Policy Enforcement (`core/policy_manager.py` & `core/rate_limiter.py`)

- **Tool Allowlist:** Tools not listed in `scope.allowed_tools` raise `PolicyDenied(TOOL_NOT_ALLOWED)`.
- **Effective Settings & Clamping:** Profile overrides (`opsec`, `approval`, `timeout_s`, `destructive`) override manifest defaults, and `timeout_s` is clamped to `policies.ceilings.timeout_s`.
- **Ports-Honoring Rule:** When `scope.allowed_ports` is non-null, tools/profiles that do not use a `port_list` input are denied (`POLICY_DENIED`) unless `ports_agnostic: true` is set in the manifest.
- **`no_destructive_actions`:** When `true`, tools or profiles with effective `destructive: true` are denied (`POLICY_DENIED`).
- **`passive_first` (implementation decision):** When `true`, `MODERATE` and `LOUD` executions against a `target_key` are denied (`POLICY_DENIED`) until a `QUIET` execution has succeeded (`status == "success"`) for that `target_key` in the same engagement.
- **Concurrency & Rate Limits:** `ConcurrencyGate` guards simultaneous runs (`BUSY` on timeout); `TokenBucket` enforces `effective_rate(scope_cfg, limit)` (`>= 1` rps).

## 4. Out-of-Band Human Approval Flow (`core/approval_manager.py` & `scripts/approve.py`)

1. Approval is required when effective `approval == "required"` OR effective `opsec` is in `scope.approval.required_for_opsec`.
2. Pending records (`appr-xxxxxxxx`) store redacted inputs and `expires_at = now + ttl_seconds`. Calling `create_pending` again for the same `(engagement_id, fingerprint)` while an unexpired `pending` record exists reuses that record.
3. A human reviews and decides out-of-band via `python scripts/approve.py list [--all] | show <id> | approve <id> | deny <id> [--by NAME]`. Refuses expired or already-decided records with a non-zero exit code.
4. Approved records are matched by `(engagement_id, fingerprint)`, checked for expiry, and atomically consumed once (`mark_consumed`). Unexpired denied records yield `APPROVAL_DENIED`; expired records are treated as absent.
5. No LLM input (such as an `approve=true` argument) can ever grant approval.

## 5. Redaction & Audit (`core/redaction.py`, `core/audit_logger.py`, `core/state_store.py`)

- `redact_text` and `redact_obj` replace sensitive key values, HTTP auth/cookie headers, `Bearer` tokens, `key=value` secrets, and JWT-looking strings with `[REDACTED]` idempotently.
- `AuditLogger.write` validates `AuditRecord`, redacts `inputs`, and appends JSONL under a thread lock without raising into callers (counting any I/O failures in `.failures`).
- `StateStore` uses `sqlite3` in WAL mode with `busy_timeout=5000` and a thread lock around writes.

## 5.1 Accepted Limitations & S7 Hardening Fixes

- **DNS TOCTOU (Mitigated for `run_nmap` & `run_curl`; Future Tool Caveat):** Both `run_nmap` (via `pin_ip: true`) and `run_curl` (via `--resolve <host>:<port>:<ip>` preserving HTTP `Host` and TLS SNI, failing closed on multi-IP answers) pin connections to the single IP validated by `ScopeChecker.check(...)`. Any future URL tool that does not support `--resolve` or `pin_ip` must explicitly document its DNS TOCTOU exposure before being enabled.
- **Per-Agent Tool Filtering (Accepted Limitation):** The server enforces the engagement's global `mcp.allowed_tools` allowlist from `scope.json`. Role-based per-agent filtering (`recon_agent` vs `sqli_agent`) is performed by `core/orchestrator.py`; server-side per-agent authorization is future work.
- **Windows Unprivileged Symlink Creation in Tests:** Standard Windows accounts without `SeCreateSymbolicLinkPrivilege` / Developer Mode cannot create real OS symlinks in `tmp_path`; `ArtifactManager.collect_out_files` still enforces `os.lstat` (`S_ISLNK`), `O_NOFOLLOW`, and `resolve().relative_to()`, verified via real `os.symlink` when permitted and `os.lstat` simulation otherwise.
- **S7 Defects Fixed (with Regression Tests First):**
  1. `mcp_server/core/docker_runner.py` (`DockerRunner.run`): added `proc.kill()` on `(OSError, subprocess.SubprocessError)` and moved `t_out.join()` / `t_err.join()` into a `finally:` block so pipe-draining threads never leak on process wait failures.
  2. `mcp_server/core/redaction.py` (`_JWT_RE`): extended JWT pattern to also redact unsigned `alg: none` JWTs with an empty third segment (`eyJ... .eyJ... .`).
  3. `scripts/approve.py` (`_load_scope_for_cli`): switched from legacy `ScopeConfig.model_validate` to `load_scope(...)` and added `NEUROPWN_SCOPE_FILE` support so out-of-band human approvals work with team-format `scope.json` files.

## 6. Integration boundaries

The Burp BApp runs separately on the host. Its bridge is disabled until `docs/phase0_findings.md` has a local-lab sample and live checks pass. Never expose the BApp directly to the orchestrator or bypass this pipeline.

The team sheet lists 15 External tools: `run_dig`, `run_whois`, `run_subfinder`, `run_httpx`, `run_whatweb`, `run_nmap`, `run_nuclei`, `run_nmap_vuln`, `run_nikto`, `run_ffuf`, `run_curl`, `run_sqlmap`, `run_dalfox`, `run_cors_scan`, and `run_jwt_scan`. The sheet has 8 Internal tools (delegation, findings DB, lead board, CVE RAG, PoC capture/verification, and reports); exact internal names are not documented. Internal tool calls remain outside this server except target HTTP actions; those must use its scope, approval, rate, and audit pipeline.
