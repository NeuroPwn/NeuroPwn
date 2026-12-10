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
import stat
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

BASE_DIR = Path(__file__).resolve().parent          # NeuroPwn/verification
PROJECT_ROOT = BASE_DIR.parent                       # NeuroPwn/
EVIDENCE_ROOT = PROJECT_ROOT / "data" / "evidence"

# Statuses that mean "run_curl actually produced a usable response" --
# everything else is a non-capture outcome this tool must propagate, not hide.
_SUCCESS_LIKE = {"success", "deduplicated"}
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_FORBIDDEN_CURL_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection",
    "upgrade", "expect", "proxy-authorization",
})

# In-memory replay argument cache so on-disk meta.json never stores raw secrets.
_LIVE_REPLAY_CACHE: Dict[str, Dict[str, Any]] = {}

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
    "privatekey", "pin", "client_secret", "access_key",
)
_SENSITIVE_NAME_GROUP = (
    r"[A-Za-z0-9_.-]*(?:" + "|".join(_SENSITIVE_FIELD_SUBSTRINGS) + r")[A-Za-z0-9_.-]*"
)
_REDACT_JSON_STR_PATTERN = re.compile(
    r'("(' + _SENSITIVE_NAME_GROUP + r')"\s*:\s*)"((?:\\.|[^"\\])*)"',
    re.IGNORECASE,
)
_REDACT_JSON_SCALAR_PATTERN = re.compile(
    r'("(' + _SENSITIVE_NAME_GROUP + r')"\s*:\s*)(-?\d+(?:\.\d+)?|true|false)\b',
    re.IGNORECASE,
)
_REDACT_KV_PATTERN = re.compile(
    r"\b(" + _SENSITIVE_NAME_GROUP + r")(\s*[=:]\s*)(?!\[REDACTED\])"
    r"(\"[^\"]*\"|'[^']*'|[^\s&;,\"'<>]+)",
    re.IGNORECASE,
)
_REDACT_BEARER_PATTERN = re.compile(
    r"\b(Bearer\s+)(?!\[REDACTED\])([A-Za-z0-9._~+/=-]+)",
    re.IGNORECASE,
)
_REDACT_JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.(?:[A-Za-z0-9_-]{4,}\b|(?=$|[^A-Za-z0-9_-]))"
)

REDACTED_PLACEHOLDER = "[REDACTED]"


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
                "status_code": self.canned_status_code,
                "response_headers": {
                    "Content-Type": "application/json",
                    "Set-Cookie": "session=abc123; HttpOnly",
                },
                "body_excerpt": self.canned_body,
                "body_truncated": False,
            },
            "error": None,
            "artifacts": [],
            "evidence_file": None,
            "metadata": {"duration_ms": 42, "opsec": "MODERATE", "truncated": False},
        }


# ---------------------------------------------------------------------------
# Redaction + HTTP reconstruction helpers (shared with verifier.py)
# ---------------------------------------------------------------------------

def _is_sensitive_header(name: str) -> bool:
    low = name.strip().lower()
    if low in _REDACT_HEADER_NAMES:
        return True
    return any(sub in low for sub in ("token", "secret", "pass", "apikey", "api-key", "api_key", "cookie", "auth"))


def redact_headers(headers: Optional[Dict[str, str]]) -> Tuple[Dict[str, str], List[str]]:
    """Returns (redacted_headers, names_that_were_redacted)."""
    if not headers or not isinstance(headers, dict):
        return {}, []
    out: Dict[str, str] = {}
    redacted: List[str] = []
    for k, v in headers.items():
        key_str = str(k)
        val_str = str(v) if v is not None else ""
        if _is_sensitive_header(key_str):
            out[key_str] = REDACTED_PLACEHOLDER
            redacted.append(key_str)
        else:
            cleaned, sub_found = redact_body(val_str)
            out[key_str] = cleaned
            redacted.extend(sub_found)
    return out, redacted


def redact_body(body: Optional[str]) -> Tuple[str, List[str]]:
    """Redact JSON string/scalar secret fields, key=value secrets, Bearer tokens, and JWTs."""
    if not body:
        return (body or ""), []
    found: List[str] = []

    def _sub_json_str(m: "re.Match[str]") -> str:
        found.append(m.group(2))
        return f'{m.group(1)}"{REDACTED_PLACEHOLDER}"'

    def _sub_json_scalar(m: "re.Match[str]") -> str:
        found.append(m.group(2))
        return f'{m.group(1)}"{REDACTED_PLACEHOLDER}"'

    def _sub_kv(m: "re.Match[str]") -> str:
        found.append(m.group(1))
        return f"{m.group(1)}{m.group(2)}{REDACTED_PLACEHOLDER}"

    def _sub_bearer(m: "re.Match[str]") -> str:
        found.append("Authorization")
        return f"{m.group(1)}{REDACTED_PLACEHOLDER}"

    def _sub_jwt(_m: "re.Match[str]") -> str:
        found.append("jwt")
        return REDACTED_PLACEHOLDER

    redacted_body = _REDACT_JSON_STR_PATTERN.sub(_sub_json_str, body)
    redacted_body = _REDACT_JSON_SCALAR_PATTERN.sub(_sub_json_scalar, redacted_body)
    redacted_body = _REDACT_BEARER_PATTERN.sub(_sub_bearer, redacted_body)
    redacted_body = _REDACT_KV_PATTERN.sub(_sub_kv, redacted_body)
    redacted_body = _REDACT_JWT_PATTERN.sub(_sub_jwt, redacted_body)
    return redacted_body, found


def redact_url(url: str) -> Tuple[str, List[str]]:
    """Redact credentials in userinfo or sensitive query parameters in a URL."""
    if not url:
        return "", []
    found: List[str] = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_body(url)
    netloc = parts.netloc
    if "@" in netloc:
        _userinfo, hostpart = netloc.rsplit("@", 1)
        netloc = f"{REDACTED_PLACEHOLDER}@{hostpart}"
        found.append("url_userinfo")
    query = parts.query
    if query:
        query, q_found = redact_body(query)
        found.extend(q_found)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)), found


def _shell_single_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _shell_double_quote(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
    )
    return f'"{escaped}"'


def build_curl_command(method: str, url: str, headers: Optional[Dict[str, str]],
                        body: Optional[str]) -> str:
    """A human-readable, shell-safe curl command for reports using REDACTED inputs."""
    parts = ["curl", "-i", "-X", method]
    for k, v in (headers or {}).items():
        parts.append("-H")
        parts.append(_shell_double_quote(f"{k}: {v}"))
    if body:
        parts.append("--data-raw")
        parts.append(_shell_single_quote(body))
    parts.append(_shell_double_quote(url))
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


def extract_curl_response(data: Optional[Dict[str, Any]]) -> Tuple[int, Dict[str, str], str]:
    """Read real MCP run_curl output ('response_headers', 'body_excerpt') as well as
    legacy mock keys ('headers', 'body')."""
    payload = data if isinstance(data, dict) else {}
    status_code = int(payload.get("status_code") or 0)
    raw_headers = payload.get("response_headers")
    if raw_headers is None:
        raw_headers = payload.get("headers")
    headers = dict(raw_headers) if isinstance(raw_headers, dict) else {}
    body = payload.get("body_excerpt")
    if body is None:
        body = payload.get("body")
    return status_code, headers, str(body or "")


def parse_poc_request(raw_poc: Any, target: Optional[str]) -> Tuple[str, Optional[str], Dict[str, str], Optional[str]]:
    """Accept either structured {method, url, headers?, body?} or raw HTTP request text."""
    base = str(target or "").strip()
    if base and "://" not in base:
        base = "http://" + base

    if isinstance(raw_poc, dict):
        method = str(raw_poc.get("method") or "GET").strip().upper()
        raw_url = str(raw_poc.get("url") or "").strip()
        url = (
            raw_url
            if raw_url.startswith(("http://", "https://"))
            else (urljoin(base.rstrip("/") + "/", raw_url.lstrip("/")) if raw_url and base else None)
        )
        raw_hdrs = raw_poc.get("headers")
        headers = (
            {
                str(k): str(v)
                for k, v in raw_hdrs.items()
                if str(k).strip().lower() not in _FORBIDDEN_CURL_HEADERS
            }
            if isinstance(raw_hdrs, dict)
            else {}
        )
        body = raw_poc.get("body")
        return method, url, headers, (str(body) if body is not None else None)

    if isinstance(raw_poc, str) and raw_poc.strip():
        text = raw_poc.strip()
        if text.startswith(("http://", "https://")) and "\n" not in text:
            return "GET", text, {}, None
        normalized = text.replace("\r\n", "\n")
        head_block, _, body_part = normalized.partition("\n\n")
        lines = [ln for ln in head_block.split("\n") if ln.strip()]
        if not lines:
            return "GET", None, {}, None
        first_parts = lines[0].strip().split()
        if len(first_parts) >= 2 and first_parts[0].upper() in {
            "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"
        }:
            method = first_parts[0].upper()
            req_target = first_parts[1]
            headers: Dict[str, str] = {}
            host_hdr = ""
            for hline in lines[1:]:
                if ":" not in hline:
                    continue
                hk, hv = hline.split(":", 1)
                hk_clean = hk.strip()
                hv_clean = hv.strip()
                if hk_clean.lower() == "host":
                    host_hdr = hv_clean
                elif hk_clean.lower() not in _FORBIDDEN_CURL_HEADERS:
                    headers[hk_clean] = hv_clean
            if req_target.startswith(("http://", "https://")):
                url = req_target
            elif base:
                url = urljoin(base.rstrip("/") + "/", req_target.lstrip("/"))
            elif host_hdr:
                scheme = "https" if host_hdr.endswith(":443") else "http"
                url = f"{scheme}://{host_hdr}/{req_target.lstrip('/')}"
            else:
                url = None
            return method, url, headers, (body_part if body_part else None)

    return "GET", None, {}, None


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


def resolve_safe_bundle_dir(finding_id: str) -> Optional[Path]:
    """Validate finding_id syntax (no '..', separators, or hidden prefix) and return raw bundle Path."""
    if not isinstance(finding_id, str):
        return None
    cleaned = finding_id.strip()
    if not _FINDING_ID_RE.fullmatch(cleaned) or ".." in cleaned:
        return None
    return EVIDENCE_ROOT / f"poc_{cleaned}"


def get_live_replay_arguments(bundle_rel_posix: str, fallback: Dict[str, Any]) -> Dict[str, Any]:
    cached = _LIVE_REPLAY_CACHE.get(bundle_rel_posix.rstrip("/"))
    return dict(cached) if isinstance(cached, dict) else dict(fallback)


# ---------------------------------------------------------------------------
# capture_poc_bundle
# ---------------------------------------------------------------------------

def capture_poc_bundle(arguments: Dict[str, Any], call_tool: ToolCaller) -> Dict[str, Any]:
    """Implements the capture_poc_bundle tool. `arguments` must match
    config/internal_tool_schemas.json's capture_poc_bundle.request shape:
    {finding_id, target, poc_request: {method, url, headers?, body?} | raw_http_string}.
    """
    errors: List[str] = []
    if not isinstance(arguments, dict):
        return {
            "status": "invalid_input",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": ["capture_poc_bundle arguments must be an object"],
        }

    raw_finding_id = arguments.get("finding_id")
    finding_id = raw_finding_id.strip() if isinstance(raw_finding_id, str) else ""
    target = arguments.get("target")
    method, url, req_headers, req_body = parse_poc_request(arguments.get("poc_request"), target)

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

    raw_bundle_dir = resolve_safe_bundle_dir(finding_id)
    if raw_bundle_dir is None:
        return {
            "status": "invalid_input",
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": None,
            "errors": ["finding_id must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$ without '..' or separators"],
        }

    curl_args: Dict[str, Any] = {"url": url, "method": method, "include_body": True}
    if req_headers:
        curl_args["headers"] = req_headers
    if req_body and method not in ("GET", "HEAD", "OPTIONS"):
        curl_args["body"] = req_body

    result = call_tool("run_curl", curl_args)
    if not isinstance(result, dict):
        result = {"status": "error", "error": "run_curl returned non-object result"}
    status = result.get("status", "error")

    if status == "approval_required":
        data_obj = result.get("data")
        approval_obj = (
            (data_obj.get("approval") if isinstance(data_obj, dict) else None)
            or result.get("approval")
        )
        appr_id = approval_obj.get("approval_id") if isinstance(approval_obj, dict) else result.get("approval_id")
        appr_errs = [f"human approval required ({appr_id})"] if appr_id else ["human approval required"]
        out: Dict[str, Any] = {
            "status": status,
            "evidence_bundle_path": None,
            "response_sha256": None,
            "curl_command": None,
            "redacted_fields": [],
            "approval": approval_obj,
            "errors": appr_errs,
        }
        if appr_id:
            out["approval_id"] = appr_id
        return out

    if status not in _SUCCESS_LIKE:
        err = result.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else str(err)
        if not msg and isinstance(result.get("errors"), list) and result["errors"]:
            msg = str(result["errors"][0])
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

    resp_status_code, resp_headers, resp_body = extract_curl_response(result.get("data"))

    redacted_url, url_redacted_fields = redact_url(url)
    redacted_req_headers, req_redacted_names = redact_headers(req_headers)
    redacted_resp_headers, resp_redacted_names = redact_headers(resp_headers)
    redacted_resp_body, resp_body_redacted_fields = redact_body(resp_body)
    redacted_req_body, req_body_redacted_fields = redact_body(req_body)

    all_redacted = sorted(set(
        url_redacted_fields
        + req_redacted_names
        + resp_redacted_names
        + resp_body_redacted_fields
        + req_body_redacted_fields
    ))

    request_http = build_request_http(method, redacted_url, redacted_req_headers, redacted_req_body)
    response_http = build_response_http(resp_status_code, redacted_resp_headers, redacted_resp_body)
    curl_command = build_curl_command(method, redacted_url, redacted_req_headers, redacted_req_body)
    response_sha256 = sha256_of(response_http)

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
            "errors": ["finding_id resolves outside data/evidence/"],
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

    for fname, content in (
        ("request.http", request_http),
        ("response.http", response_http),
        ("curl_command.txt", curl_command + "\n"),
    ):
        (bundle_dir / fname).write_text(content, encoding="utf-8")

    redacted_replay_args: Dict[str, Any] = {
        "url": redacted_url,
        "method": method,
        "include_body": True,
    }
    if redacted_req_headers:
        redacted_replay_args["headers"] = redacted_req_headers
    if redacted_req_body and method not in ("GET", "HEAD", "OPTIONS"):
        redacted_replay_args["body"] = redacted_req_body

    evidence_rel_posix = bundle_dir.relative_to(PROJECT_ROOT.resolve()).as_posix()
    _LIVE_REPLAY_CACHE[evidence_rel_posix] = dict(curl_args)

    meta = {
        "finding_id": finding_id,
        "target": target,
        "method": method,
        "url": redacted_url,
        "response_sha256": response_sha256,
        "redacted_fields": all_redacted,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "replay_arguments": redacted_replay_args,
    }
    (bundle_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    evidence_bundle_path = evidence_rel_posix + "/"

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
