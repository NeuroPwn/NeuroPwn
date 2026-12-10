#!/usr/bin/env python3
"""
verification/poc_bundler.py — NeuroPwn :: Verification :: capture_poc_bundle
==============================================================================

Role
----
Implements the `capture_poc_bundle` internal tool (see
config/internal_tool_schemas.json for the full request/response contract).
Called by verifier_agent (agents/verifier_agent.md, Section 1 step 4) as the
first half of its Prove-or-Suppress verification: given a candidate finding's
proposed HTTP request, this module sends it EXACTLY ONCE via the external
`run_curl` MCP tool, saves the full request/response pair with secrets
redacted, and returns a path + hash verifier_agent can later hand to
`verify_poc_bundle` (verification/verifier.py) for independent replay.

Hard rule (per agents/verifier_agent.md step 5 and CONTRACTS.md Section 4/5):
this module NEVER makes a raw HTTP request itself (no urllib/http.client
socket calls to the target). Every request goes through a `ToolCaller` --
an injected callable with the exact same shape as every other tool call in
NeuroPwn (`{"tool": ..., "arguments": {...}} -> execution_result.json shape`).
This is identical in spirit to the LLM-adapter pattern already used in
memory/rag/cve_agent_interface.py (BrainLLMAdapter): the real implementation
doesn't exist yet (core/orchestrator.py is still a stub), so this module is
written against the INTERFACE that orchestrator will eventually provide, and
ships a MockToolCaller so it can be developed, tested, and demoed completely
standalone right now.

Why this matters: routing through run_curl means every PoC-capture request
still passes through the SAME scope check, rate limiter, and audit log as
every other tool call (the MCP team's explicit requirement) -- a raw
urllib.request.urlopen() call from inside this file would silently bypass
all of that.

Decoupling: standard library only. No third-party packages.

CLI
---
    python poc_bundler.py --demo
        Runs a self-contained demo against MockToolCaller so you can see the
        whole flow (and the bundle it writes to disk) without any live
        target, MCP server, or orchestrator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

BASE_DIR = Path(__file__).resolve().parent          # NeuroPwn/verification
PROJECT_ROOT = BASE_DIR.parent                       # NeuroPwn/
EVIDENCE_ROOT = PROJECT_ROOT / "data" / "evidence"

# Statuses that mean "run_curl actually produced a usable response" --
# everything else is a non-capture outcome this tool must propagate, not hide.
_SUCCESS_LIKE = {"success", "deduplicated"}

# Header names (case-insensitive) whose VALUES get replaced wholesale.
_REDACT_HEADER_NAMES = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "proxy-authorization",
}

# Body/JSON field names (case-insensitive) whose VALUES get replaced when the
# body looks like JSON. SUBSTRING match on purpose (not an exact-name list):
# an earlier exact-match version of this pattern missed "session_token"
# (only "token" and "session_id" were listed, not the compound) and let a
# real secret through in testing -- see the demo output / project history.
# For a security tool whose explicit job is "zero secret leakage"
# (agents/verifier_agent.md Section 3), the failure direction must be
# over-redaction, never under-redaction, so this errs on catching more field
# NAMES than are strictly necessary rather than risk missing a variant.
# Deliberately simple (regex, not a full JSON-aware redactor) -- see
# redact_body()'s docstring for why.
_SENSITIVE_FIELD_SUBSTRINGS = (
    "password", "passwd", "pwd", "token", "secret", "apikey", "api_key",
    "api-key", "session", "auth", "credential", "otp", "private_key",
    "privatekey",
)
_REDACT_BODY_FIELD_PATTERN = re.compile(
    r'("[A-Za-z0-9_-]*(?:' + "|".join(_SENSITIVE_FIELD_SUBSTRINGS) + r')[A-Za-z0-9_-]*"\s*:\s*)"([^"]*)"',
    re.IGNORECASE,
)

REDACTED_PLACEHOLDER = "[REDACTED]"
_SAFE_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_finding_id(finding_id: Any) -> str:
    """Validate finding_id as a safe single-segment identifier (no traversal or separators)."""
    if not isinstance(finding_id, str) or not _SAFE_FINDING_ID_RE.match(finding_id) or ".." in finding_id:
        raise ValueError("invalid finding_id: must be 1-64 safe characters without '..' or path separators")
    return finding_id


def _is_symlink_path(path: Path) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(path).st_mode)
    except OSError:
        return False


def ensure_no_symlinks_to(anchor: Path, target_path: Path) -> None:
    """Reject any symlink along target_path under anchor (defense against symlink escapes)."""
    cur = anchor
    rel = target_path.relative_to(anchor)
    for part in rel.parts:
        cur = cur / part
        if _is_symlink_path(cur):
            raise ValueError(f"unsafe symlink in evidence path: {cur}")


# ---------------------------------------------------------------------------
# ToolCaller interface -- the seam this module is deliberately built around.
# ---------------------------------------------------------------------------

class ToolCaller(Protocol):
    """Anything shaped like `core.orchestrator`'s eventual tool dispatcher.

    Must accept a tool name + arguments dict and return a dict matching
    docs/external_contracts/execution_result.json: at minimum
    {"status": ..., "data": {...}, "artifacts": [...], "evidence_file": ...,
    "error": ..., "metadata": {...}}.
    """

    def __call__(self, tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        ...


class MockToolCaller:
    """Standalone stand-in for run_curl, for development/testing without a
    live MCP server. Returns a shape-correct, plausible execution_result.json
    response so this module (and verifier.py) can be fully exercised and
    smoke-tested before core/orchestrator.py exists.

    NOT a scope checker, NOT a real HTTP client -- do not use this for
    anything except local development of poc_bundler.py/verifier.py
    themselves.
    """

    def __init__(self, canned_body: str = "", canned_status_code: int = 200,
                 fail_with_status: Optional[str] = None):
        self.canned_body = canned_body
        self.canned_status_code = canned_status_code
        self.fail_with_status = fail_with_status
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        self.calls.append({"tool": tool, "arguments": arguments})
        if self.fail_with_status:
            return {
                "execution_id": f"mock-{uuid.uuid4().hex[:8]}",
                "tool": tool,
                "status": self.fail_with_status,
                "success": False,
                "data": {},
                "error": {"code": "MOCK_FAILURE", "message": "mock forced failure"},
                "artifacts": [],
                "evidence_file": None,
                "metadata": {"duration_ms": 5, "opsec": "MODERATE", "truncated": False},
            }
        return {
            "execution_id": f"mock-{uuid.uuid4().hex[:8]}",
            "tool": tool,
            "status": "success",
            "success": True,
            "data": {
                "request_summary": {
                    "method": str(arguments.get("method") or "GET").upper(),
                    "url": str(arguments.get("url") or ""),
                },
                "status_code": self.canned_status_code,
                "response_headers": {"Content-Type": "application/json", "Set-Cookie": "session=abc123; HttpOnly"},
                "body_excerpt": self.canned_body,
                "body_truncated": False,
                "body_bytes": len(self.canned_body.encode("utf-8", errors="replace")),
                "response_sha256": sha256_of(self.canned_body),
                "redirect_location": None,
            },
            "error": None,
            "artifacts": [],
            "evidence_file": None,
            "metadata": {"duration_ms": 42, "opsec": "MODERATE", "truncated": False},
        }


# ---------------------------------------------------------------------------
# Redaction + HTTP reconstruction helpers (shared with verifier.py)
# ---------------------------------------------------------------------------

def redact_headers(headers: Optional[Dict[str, str]]) -> (Dict[str, str], List[str]):
    """Returns (redacted_headers, names_that_were_redacted)."""
    if not headers:
        return {}, []
    out: Dict[str, str] = {}
    redacted: List[str] = []
    for k, v in headers.items():
        if k.lower() in _REDACT_HEADER_NAMES:
            out[k] = REDACTED_PLACEHOLDER
            redacted.append(k)
        else:
            out[k] = v
    return out, redacted


def redact_body(body: Optional[str]) -> (str, List[str]):
    """Best-effort redaction of common secret-shaped JSON fields in a response
    or request body. Deliberately a regex, not a full JSON parse: response
    bodies are frequently not valid JSON (HTML error pages, truncated output,
    plain text), and a parse failure must never cause us to skip redaction
    silently. A regex over the raw text degrades gracefully instead.
    """
    if not body:
        return (body or ""), []
    found: List[str] = []

    def _sub(m: "re.Match[str]") -> str:
        found.append(m.group(0).split('"')[1])  # the field name
        return f'{m.group(1)}"{REDACTED_PLACEHOLDER}"'

    redacted_body = _REDACT_BODY_FIELD_PATTERN.sub(_sub, body)
    return redacted_body, found


def build_curl_command(method: str, url: str, headers: Optional[Dict[str, str]],
                        body: Optional[str]) -> str:
    """A human-readable, copy-pasteable curl command for reports. Uses the
    REDACTED headers/body (never the raw secret values) -- this string ends
    up directly in report_agent's output, never only in local evidence.
    """
    parts = ["curl", "-i", "-X", shlex.quote(method)]
    for k, v in (headers or {}).items():
        parts.append("-H")
        parts.append(shlex.quote(f"{k}: {v}"))
    if body:
        parts.append("--data-raw")
        parts.append(shlex.quote(body))
    parts.append(shlex.quote(url))
    return " ".join(parts)


def build_request_http(method: str, url: str, headers: Optional[Dict[str, str]],
                        body: Optional[str]) -> str:
    # Minimal origin-form reconstruction; good enough for evidence/reporting,
    # not a byte-perfect wire capture (we don't control the real client).
    lines = [f"{method} {url} HTTP/1.1"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    if body:
        lines.append(body)
    return "\n".join(lines)


def build_response_http(status_code: int, headers: Optional[Dict[str, str]],
                         body: str) -> str:
    lines = [f"HTTP/1.1 {status_code}"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.append(body)
    return "\n".join(lines)


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


# ---------------------------------------------------------------------------
# capture_poc_bundle
# ---------------------------------------------------------------------------

def capture_poc_bundle(arguments: Dict[str, Any], call_tool: ToolCaller) -> Dict[str, Any]:
    """Implements the capture_poc_bundle tool. `arguments` must match
    config/internal_tool_schemas.json's capture_poc_bundle.request shape:
    {finding_id, target, poc_request: {method, url, headers?, body?}}.
    """
    errors: List[str] = []
    finding_id = arguments.get("finding_id")
    target = arguments.get("target")
    poc_request = arguments.get("poc_request") or {}
    method = (poc_request.get("method") or "GET").upper()
    url = poc_request.get("url")
    req_headers = poc_request.get("headers") or {}
    req_body = poc_request.get("body")

    if not finding_id or not target or not url:
        return {
            "status": "invalid_input",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": ["capture_poc_bundle requires finding_id, target, and poc_request.url"],
        }

    try:
        safe_finding_id = validate_finding_id(finding_id)
    except ValueError as exc:
        return {
            "status": "invalid_input",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": [str(exc)],
        }

    curl_args: Dict[str, Any] = {"url": url, "method": method, "include_body": True}
    if req_headers:
        curl_args["headers"] = req_headers
    if req_body and method not in ("GET", "HEAD", "OPTIONS"):
        curl_args["body"] = req_body

    result = call_tool("run_curl", curl_args)
    status = result.get("status", "error")

    if status == "approval_required":
        data_obj = result.get("data") if isinstance(result.get("data"), dict) else {}
        approval_obj = data_obj.get("approval") or result.get("approval")
        approval_id = (
            approval_obj.get("approval_id") if isinstance(approval_obj, dict) else None
        ) or result.get("approval_id")
        err_obj = result.get("error") if isinstance(result.get("error"), dict) else {}
        err_msg = err_obj.get("message") or (
            f"Human approval required ({approval_id})" if approval_id else "Human approval required"
        )
        out: Dict[str, Any] = {
            "status": status,
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": approval_obj,
            "errors": [err_msg],
        }
        if approval_id:
            out["approval_id"] = approval_id
        return out

    if status not in _SUCCESS_LIKE:
        err = result.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else str(err)
        errors.append(msg or f"run_curl returned status={status!r}")
        return {
            "status": status,
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": errors,
        }

    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    resp_status_code = data.get("status_code", 0)
    resp_headers = data.get("response_headers") if data.get("response_headers") is not None else (data.get("headers") or {})
    if not isinstance(resp_headers, dict):
        resp_headers = {}
    raw_body = data.get("body_excerpt") if data.get("body_excerpt") is not None else data.get("body")
    resp_body = raw_body if isinstance(raw_body, str) else ("" if raw_body is None else str(raw_body))

    redacted_req_headers, req_redacted_names = redact_headers(req_headers)
    redacted_resp_headers, resp_redacted_names = redact_headers(resp_headers)
    redacted_resp_body, resp_body_redacted_fields = redact_body(resp_body)
    redacted_req_body, req_body_redacted_fields = redact_body(req_body)

    all_redacted = sorted(set(
        req_redacted_names + resp_redacted_names
        + resp_body_redacted_fields + req_body_redacted_fields
    ))

    request_http = build_request_http(method, url, redacted_req_headers, redacted_req_body)
    response_http = build_response_http(resp_status_code, redacted_resp_headers, redacted_resp_body)
    curl_command = build_curl_command(method, url, redacted_req_headers, redacted_req_body)
    response_sha256 = sha256_of(response_http)

    raw_bundle_dir = EVIDENCE_ROOT / f"poc_{safe_finding_id}"
    try:
        ensure_no_symlinks_to(PROJECT_ROOT, EVIDENCE_ROOT)
        ensure_no_symlinks_to(PROJECT_ROOT, raw_bundle_dir)
    except ValueError as exc:
        return {
            "status": "error",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": [str(exc)],
        }

    EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    evidence_root_resolved = EVIDENCE_ROOT.resolve()
    bundle_dir = raw_bundle_dir.resolve()
    if not bundle_dir.is_relative_to(evidence_root_resolved) or bundle_dir == evidence_root_resolved:
        return {
            "status": "invalid_input",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": ["invalid finding_id resolves outside evidence root"],
        }
    try:
        bundle_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("request.http", "response.http", "curl_command.txt", "meta.json"):
            ensure_no_symlinks_to(PROJECT_ROOT, raw_bundle_dir / fname)
    except ValueError as exc:
        return {
            "status": "error",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": [str(exc)],
        }
    (bundle_dir / "request.http").write_text(request_http, encoding="utf-8")
    (bundle_dir / "response.http").write_text(response_http, encoding="utf-8")
    (bundle_dir / "curl_command.txt").write_text(curl_command + "\n", encoding="utf-8")

    meta = {
        "finding_id": safe_finding_id,
        "target": target,
        "method": method,
        "url": url,
        "response_sha256": response_sha256,
        "redacted_fields": all_redacted,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        # Stored so verify_poc_bundle can reissue the exact same call without
        # the caller needing to re-supply poc_request a second time.
        "replay_arguments": curl_args,
    }
    (bundle_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    evidence_bundle_path = bundle_dir.relative_to(PROJECT_ROOT.resolve()).as_posix() + "/"

    return {
        "status": status,
        "evidence_bundle_path": evidence_bundle_path,
        "response_sha256": response_sha256,
        "curl_command": curl_command,
        "redacted_fields": all_redacted,
        "approval": None,
        "errors": [],
    }


# ---------------------------------------------------------------------------
# CLI / self-test
# ---------------------------------------------------------------------------

def _demo() -> None:
    print("=== capture_poc_bundle demo (MockToolCaller, no live target) ===\n")
    mock = MockToolCaller(
        canned_body='{"error":"SQLITE_ERROR: near \\"SELECT\\"","session_token":"abc123supersecret"}',
        canned_status_code=500,
    )
    result = capture_poc_bundle(
        {
            "finding_id": "WEB-001",
            "target": "http://localhost:3000",
            "poc_request": {
                "method": "GET",
                "url": "http://localhost:3000/rest/products/search?q=%27",
                "headers": {"Authorization": "Bearer super-secret-value", "Accept": "application/json"},
            },
        },
        call_tool=mock,
    )
    print(json.dumps(result, indent=2))
    if result["evidence_bundle_path"]:
        bundle_dir = PROJECT_ROOT / result["evidence_bundle_path"]
        print(f"\nSaved bundle contents ({bundle_dir}):")
        for f in sorted(bundle_dir.iterdir()):
            print(f"  - {f.name}")
        print("\nresponse.http (redaction check):")
        print((bundle_dir / "response.http").read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="capture_poc_bundle (verification/poc_bundler.py)")
    parser.add_argument("--demo", action="store_true", help="run a self-contained demo with MockToolCaller")
    args = parser.parse_args()
    if args.demo:
        _demo()
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
