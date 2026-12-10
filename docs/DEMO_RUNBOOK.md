# NeuroPwn MCP Server — Windows Demo Runbook (Copy-Paste)

Use **only** an authorized local lab target (OWASP Juice Shop running locally in Docker). Never point this demo at external or unauthorized targets.

---

## 1. Pre-Flight Setup (Run Before Going Live)

1. Start **Docker Desktop** and wait until the engine shows **Running**.
2. Open **PowerShell** in the `NeuroPwn` repository root and activate the virtual environment:

```powershell
cd "<path-to-NeuroPwn>"
.\.venv\Scripts\Activate.ps1
```

3. Start the authorized local lab (**OWASP Juice Shop**, published on `127.0.0.1:3000`):

```powershell
docker run -d --rm --name neuropwn-lab-juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1
# Capture the lab container's Docker bridge IP (needed because container 127.0.0.1 != host 127.0.0.1)
$LAB_IP = docker inspect -f "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}" neuropwn-lab-juiceshop
Write-Host "Juice Shop bridge IP: $LAB_IP"
```

4. Run host readiness, image check, config check, and tool list (all verified on this host):

```powershell
.\.venv\Scripts\python.exe scripts/setup_host.py
.\.venv\Scripts\python.exe scripts/check_images.py

# Use the team-format demo scope (passive_first: false, allowed_tools: run_nmap + run_curl)
$env:NEUROPWN_SCOPE_FILE = "docs\scope_demo.json"
.\.venv\Scripts\python.exe -m mcp_server.main --check
.\.venv\Scripts\python.exe -m mcp_server.main --list-tools
```

> **Live Docker target note:** `docs/scope_demo.json` allows `localhost` and `127.0.0.1` for `--mock` demos. For **live** Docker container scans against Juice Shop, copy `docs/scope_demo.json` to `mcp_server/config/scope.json`, add `$LAB_IP` (for example `172.17.0.2`) to `in_scope`, set `"allow_private_ips": true` inside `mcp`, and unset `NEUROPWN_SCOPE_FILE`. Never broaden scope to public or external hosts.

---

## 2. Connect via MCP Inspector (Windows PowerShell)

In Terminal 1, start MCP Inspector using `npx.cmd` *(Note: MCP Inspector web UI commands were **not run here**; stdio discovery and every call below are verified in automated `mcp_server/tests/test_e2e.py` using the official Python MCP SDK stdio client)*:

```powershell
# Live mode (uses Docker containers)
npx.cmd -y @modelcontextprotocol/inspector .\.venv\Scripts\python.exe -m mcp_server.main --transport stdio

# OR Mock mode (no Docker required; full pipeline + fixtures)
npx.cmd -y @modelcontextprotocol/inspector .\.venv\Scripts\python.exe -m mcp_server.main --mock --transport stdio
```

Open a second PowerShell window (**Terminal 2**) in the same directory for `scripts/approve.py` and storage inspection.

---

## 3. Live Demo Scenario (10 Steps)

Replace `<LAB_TARGET>` with `127.0.0.1` (in `--mock` mode) or `$LAB_IP` (e.g. `172.17.0.2` in live Docker mode).

1. **Tool Discovery (`tools/list`):**
   - Click **List Tools** in Inspector.
   - Expected tools: `neuropwn_status`, `run_nmap`, `run_curl`. Notice no raw CLI flag parameters and no `approve` parameter exist anywhere in the schemas.

2. **Server Health (`neuropwn_status`):**
   - Call `neuropwn_status` with `{}`.
   - Point out `engagement_id`, `enabled_tools`, `scope.warnings` (empty), `docker_health`, `burp_configured: false`, and zero secrets.

3. **Authorized Port Scan (`run_nmap` `quick`):**
   ```json
   {"target": "<LAB_TARGET>", "profile": "quick"}
   ```
   - Expected: `status: "success"`, `success: true`, parsed `data.hosts`, non-null `evidence_file`, `metadata.untrusted_output: true`, fixed `notice`.

4. **Anti-Loop Deduplication (repeat the exact same call):**
   ```json
   {"target": "<LAB_TARGET>", "profile": "quick"}
   ```
   - Expected: `status: "deduplicated"`, `deduplicated_from` pointing to Step 3's `execution_id`, same `evidence_file` — container did **not** run a second time.

5. **Default-Deny Scope Enforcement (out-of-scope target):**
   ```json
   {"target": "evil.example", "profile": "quick"}
   ```
   - Expected: `status: "denied"`, `error.code: "SCOPE_DENIED"`, `data: null`, `evidence_file: null`. Never loosen scope to make a demo pass.

6. **LOUD Action Requires Human Approval (`run_nmap` `full_tcp`):**
   ```json
   {"target": "<LAB_TARGET>", "profile": "full_tcp"}
   ```
   - Expected: `status: "approval_required"`, `approval.approval_id` (e.g. `appr-1a2b3c4d`), `approval.expires_at`.
   - *(Optional bonus)* Try sending `"approve": true` in arguments — rejected immediately with `status: "invalid_input"`.

7. **Human Out-of-Band Approval (Terminal 2):**
   ```powershell
   .\.venv\Scripts\python.exe scripts/approve.py list
   .\.venv\Scripts\python.exe scripts/approve.py show <approval_id>
   .\.venv\Scripts\python.exe scripts/approve.py approve <approval_id>
   ```
   - Point out that only the human operator on the host terminal can approve; the LLM has no access to `scripts/approve.py` or `state.db`.

8. **Retry Approved Call Once (`run_nmap` `full_tcp`):**
   ```json
   {"target": "<LAB_TARGET>", "profile": "full_tcp"}
   ```
   - Expected: `status: "success"` — approval is matched by canonical fingerprint and atomically consumed once.

9. **HTTP Probe (`run_curl` `GET` + `POST` gate):**
   - Call `run_curl`:
     ```json
     {"url": "http://<LAB_TARGET>:3000/rest/products/search?q=apple", "method": "GET"}
     ```
     Expected: `status: "success"`, `data.status_code: 200`, redacted headers, bounded `body_excerpt`, `response_sha256`, `evidence_file`.
   - Call `run_curl` with `method: "POST"` (state-changing):
     ```json
     {"url": "http://<LAB_TARGET>:3000/api/Feedbacks", "method": "POST", "headers": {"Content-Type": "application/json"}, "body": "{\"comment\":\"demo\"}"}
     ```
     Expected: `status: "approval_required"` (human approval required for `POST`/`PUT`/`PATCH`/`DELETE`).

10. **Inspect Evidence, Audit Log, and State DB (Terminal 2):**
    ```powershell
    # Inspect the evidence_file returned in Step 9 (relative to NEUROPWN_STORAGE_DIR)
    Get-Content "mcp_server\storage\<evidence_file>" -TotalCount 20

    # Tail the redacted JSONL audit trail
    Get-Content "mcp_server\storage\audit_logs\audit.jsonl" -Tail 10

    # Query execution and approval tables in SQLite
    .\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('mcp_server/storage/state/state.db'); print('EXECUTIONS:', c.execute('SELECT execution_id,tool,status,error_code FROM executions ORDER BY rowid DESC LIMIT 10').fetchall()); print('APPROVALS:', c.execute('SELECT approval_id,tool,state,decided_by,consumed_at FROM approvals ORDER BY rowid DESC LIMIT 5').fetchall())"
    ```

---

## 4. Cleanup After Demo

```powershell
docker stop neuropwn-lab-juiceshop
Remove-Item Env:NEUROPWN_SCOPE_FILE -ErrorAction SilentlyContinue
```

---

## 5. Emergency Fallbacks

| Problem During Demo | Immediate Fallback |
| :--- | :--- |
| **Docker Desktop not running / `DOCKER_UNAVAILABLE`** | Switch immediately to `--mock`: `python -m mcp_server.main --mock --transport stdio` with `NEUROPWN_SCOPE_FILE=docs\scope_demo.json`. State clearly to the audience that mock fixtures are active while the full security/approval/audit pipeline is still running live. |
| **`IMAGE_MISSING`** | Build missing image: `.\.venv\Scripts\python.exe scripts/build_images.py` (or `--only run_nmap` / `--only run_curl`), or fall back to `--mock` if offline. |
| **`TOOL_NOT_ALLOWED` or empty tool list** | Ensure `NEUROPWN_SCOPE_FILE` points to `docs\scope_demo.json` (team `config/scope.json` without an `mcp` block fails closed with `allowed_tools: []`). |
| **`POLICY_DENIED` (`passive_first`)** | Use `config/scope.json` or `docs\scope_demo.json` (`passive_first: false`), or run one of the shipped `QUIET` passive tools (`run_dig`, `run_whois`, `run_subfinder`, `run_whatweb`, `run_jwt_scan`) first when `passive_first: true`. |
| **Container cannot reach `127.0.0.1:3000`** | Use `$LAB_IP` (Juice Shop's container IP on the Docker bridge network) instead of `127.0.0.1`. |
