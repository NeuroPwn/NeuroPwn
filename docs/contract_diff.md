# Contract Diff (S2 / Amendment A1)

Field-by-field comparison between the pre-S2 implementation (`models.py`, `result_normalizer.py`, `execution_service.py`, `artifact_manager.py`, `approval_manager.py`, `server.py`) and the authored contract (`mcp_server/schemas/execution_result.json`).

## 1. `ExecutionResult` Top-Level Fields

| Field | Pre-S2 Implementation | Required (`execution_result.json` + S2) | Action |
| :--- | :--- | :--- | :--- |
| `execution_id` | `str`, `^exec-\d{8}T\d{6}Z-[0-9a-f]{8}$` | `str`, `^exec-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$` | Tighten regex to ASCII `[0-9]` |
| `engagement_id` | `str`, `^[a-z0-9][a-z0-9_-]{1,40}$` | Same | Keep |
| `tool` | `str`, `^[a-z][a-z0-9_]{2,40}$` | Same | Keep |
| `status` | `Status` (9 values) | Same | Keep |
| `success` | `bool` (allows coercion) | `StrictBool`, `true` iff `status in {success, deduplicated}` | Switch to `StrictBool` |
| `data` | `dict[str, Any] = Field(default_factory=dict)` (non-null, `{}` on errors) | `dict[str, Any] \| None`; `object` iff `status in {success, deduplicated}`, else `null`; strict `NmapData` for `run_nmap`, strict `CurlData` for `run_curl` | Make nullable, enforce cross-field rule & tool data validators, add `NmapData` & `CurlData` |
| `error` | `ErrorInfo \| None` | `null` iff `status in {success, deduplicated}`, else `ErrorInfo` matching status↔code table | Keep + tighten `ErrorInfo` |
| `approval` | `ApprovalInfo \| None`; previously set on `SUCCESS` too (`state="approved"`) | `ApprovalInfo` **only** when `status == "approval_required"`, otherwise `null` | Enforce `approval is None` whenever `status != "approval_required"` |
| `deduplicated_from` | `str \| None` | `string` iff `status == "deduplicated"`, else `null` | Keep |
| `evidence_file` | **Missing** | **Required key** (`str \| None`); `rel_path` matching one `artifacts[].path` when non-null; required string for `{success, deduplicated, tool_failed, timeout}`; `null` for `{denied, invalid_input, approval_required, busy}`; nullable for `error` | Add required field + validators + populate in pipeline/normalizer |
| `artifacts` | `list[Artifact]` (could be `[]` on `success`, `deduplicated`, `tool_failed`, `timeout`, or non-empty on `approval_required`) | `minItems: 1` for `{success, deduplicated, tool_failed, timeout}`; `maxItems: 0` for `{denied, invalid_input, approval_required, busy}` | Enforce in model validator & pipeline |
| `metadata` | `ResultMetadata` | Strict 9 fields, non-null 64-hex `manifest_hash` | Tighten `ResultMetadata` |
| `notice` | `str = DEFAULT_NOTICE` (accepted any string) | Exact constant string (`const`) | Switch to `Literal[DEFAULT_NOTICE]` |

## 2. Nested Objects

| Model / Field | Pre-S2 Implementation | Required (`execution_result.json` + S2) | Action |
| :--- | :--- | :--- | :--- |
| `ErrorInfo.message` | `str` (`min_length=1`, no upper bound) | `maxLength: 500` | Add `max_length=500`, cap `sanitize_message` to `<= 500` |
| `ErrorInfo.retryable` | `bool = False` | `StrictBool` | Switch to `StrictBool` |
| `ApprovalInfo.state` | `ApprovalState` (`pending\|approved\|denied`) | `const: "pending"` | Restrict to `Literal[ApprovalState.PENDING]` |
| `ApprovalInfo.expires_at` | **Missing** | UTC ISO-8601 `Z` date-time string | Add field, populate from `pending["expires_at"]` |
| `Artifact.kind` | `str` (`artifact_manager.py` emitted `"out_file"`) | `enum: ["stdout", "stderr", "file"]` | Restrict to `Literal["stdout", "stderr", "file"]`, change `"out_file"` → `"file"` |
| `Artifact.path` | Rejected leading `/`, `\`, `..` segment | `rel_path`: length `10..400`, `^(evidence\|results)/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`, no `".."` substring | Enforce `_validate_rel_path` on both `Artifact.path` and `ExecutionResult.evidence_file` |
| `Artifact.bytes` | `int` (`ge=0`) | `StrictInt` (`ge=0`) | Switch to `StrictInt` |
| `ResultMetadata.manifest_hash` | `str \| None = None` | Non-null 64-hex `^[0-9a-f]{64}$` | Require 64-hex string; fallback `"0" * 64` when no manifest (`UNKNOWN_TOOL`) |
| `ResultMetadata` types | `int`, `bool` | `StrictInt` for `duration_ms`, `StrictBool` for `truncated`/`mock`, `Literal[True]` for `untrusted_output` | Tighten types |
| `NmapData` / `CurlData` | Untyped `dict[str, Any]` | Strict `$defs/nmap_data` and `$defs/curl_data` with `additionalProperties: false` | Add `NmapPort`, `NmapHost`, `NmapSummary`, `NmapData`, `CurlRequestSummary`, `CurlData` models and validate in `ExecutionResult` |

## 3. Pipeline & Runtime Changes

| Component | Pre-S2 Behavior | Required Behavior |
| :--- | :--- | :--- |
| `ExecutionService` stdout evidence | Stored `stdout.txt` only when `exec_output.stdout` was truthy; mock runs had `artifacts=[]` | Always store `stdout.txt` for executed runs (even empty). When `exec_output.stdout == ""` and `exec_output.data is not None` (mock/data-only runs), store redacted compact JSON of `data` as `stdout.txt`. Set `evidence_file = stdout_art.path`. |
| `ExecutionService` deduplication | Returned `artifacts=[]`, no `evidence_file` | Read `data`, `evidence_file`, and `artifacts` from original stored result via `ArtifactManager.read_result_snapshot()` and copy verbatim with `deduplicated_from`. |
| `ExecutionService` approval | Attached `ApprovalInfo(state=APPROVED)` on `SUCCESS`; `consume()` failure raised `APPROVAL_REQUIRED` with `approval=None` | Keep `approval=None` on `SUCCESS`; attach `ApprovalInfo(state=PENDING, expires_at=...)` only on `APPROVAL_REQUIRED` (including `consume()` retry). |
| `ArtifactManager.collect_out_files` | Emitted `kind="out_file"` | Emit `kind="file"`. |
| `ArtifactManager.store_result` | Called `redact_obj(result.data)` unconditionally | Preserve `None` when `result.data is None`. |
| `scripts/export_schemas.py` | Overwrote all 3 schema files from Pydantic models | Generate **only** `tool_manifest.json`; `execution_request.json`, `execution_result.json`, and `examples.json` are authored files. |
| `core/server.py` (`neuropwn_status`) | Wrapped `neuropwn_status` in `ExecutionResult` (`artifacts=[]`, `manifest_hash=None`); fallback used `data={}` | Return `neuropwn_status` as its own small JSON object (not `ExecutionResult`, per S2 Task 7 & `execution_result.json`); fix fallback `ExecutionResult` (`data=None`, `evidence_file=None`, `manifest_hash="0"*64`). |
