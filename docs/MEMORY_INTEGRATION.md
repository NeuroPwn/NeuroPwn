> Consolidated deployment (2026-12-06): current source is `D:\NeuroPwn-Rag\project`, assets `D:\NeuroPwn-Rag\runtime`, Python `D:\NeuroPwn-Rag\environment\Scripts\python.exe`, private binding `D:\NeuroPwn-Rag\private\HOST_BINDING.json`, state `D:\NeuroPwn-Rag\state\serving`. Start/stop via the parent `maintenance/start.ps1` and `stop.ps1`. The former trial/host paths below are historical; use the parent README and maintenance/MIGRATION_PATH_MAP.json for relocation, not archived bootstrap commands. Service8765 now runs the same tested66-source latest revision. Private HTTPS and credentials are unchanged.

# Memory consumer contract

For the tested explicit per-instance Team gateway integration, see
`LATEST_LOCAL_INTEGRATION.md` and `memory.rag.neuropwn_local_gateway`. This opt-in
path records real RAG arguments/outcomes durably; the protected default Team
bridge described below remains unchanged and is not automatically selected.

The existing package initializer and `memory/rag` imports are preserved.
`schema.sql`, `db_manager.py`, `lead_board.py`, `audit_log.py` and `_common.py`
are all required. Runtime dependencies: Python standard library only.

The trusted consuming orchestrator must initialize `DatabaseManager(path)` using
`initialize()` once, with a distinct writable findings path. Alternatively set
`NEUROPWN_FINDINGS_DB`; the default is `data/findings.db`. Reads never initialize
missing state. Foreign or incompatible schemas are rejected without migrations.

After a tool really executes, call `record_execution(target, tool_name, arguments,
result_summary, execution_id=stable_id, tool_status=...)`. Do not record denied
approvals or infrastructure-busy decisions as executed scans. Arguments are hashed;
tool name/target duplicate detection does not perform external execution locking.
Use a stable immutable execution ID for retries. Record findings with
`record_finding(execution_id, finding_id=..., ...)`; optional verdict/CVE/PoC/year/
remediation annotations remain unknown until explicitly supplied. No year, verdict,
version or CVE is inferred.

For agent requests, call `dispatch_memory_tool(call, caller_agent=trusted_role,
db_path=path)`. Never trust a role supplied in model tool arguments.
`query_findings_db`, `get_leads` and `update_lead_status` enforce the actual
`config/internal_tool_schemas.json` allowlists. The CVE agent cannot read findings.
Low-level Python recorders are trusted internal functions, not an authentication
boundary, and are not additional public RAG MCP tools.

Persist producer leads using `LeadBoard(path).ingest_agent_response(response)` or
`ingest_leads(source_agent, leads)`. Exact target/title duplicates preserve identity
and state. Lifecycle: open -> investigating/killed/reported; investigating ->
killed/reported. No reopen; killed requires reason. Audit and business writes commit
atomically. Audit triggers prevent normal SQL updates/deletes; this is not a
cryptographic tamper-proof log. Redaction is best effort; avoid supplying secrets.

`AuditLog(path).read_events(target=..., after_id=..., limit=...)` reads the audit.
The runnable synthetic example covers persistence, unknown annotations, role denial,
idempotency, the lead lifecycle and audit without fabricating a live scan.
The fetched team core now has a different bridge API: full application wiring,
authorization/scope enforcement and external execution deduplication remain owner work.

At fetched main aee7880 the protected MemoryBridge expects module-level init_db/record_execution/query_findings and LeadBoardBridge expects add_lead; our explicit DatabaseManager/LeadBoard APIs do not match. That bridge would use its fallback. No implicit persistence shim is supplied because it omits execution arguments/identity and lead priority. Owner-controlled signature agreement is required before claiming durable full-Team integration. Foreign nonempty schemas, including view-only schemas and legal sqliteX names, are refused unchanged; only the literal reserved sqlite_ prefix is excluded from emptiness checks.
