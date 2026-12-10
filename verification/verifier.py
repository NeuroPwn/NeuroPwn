#!/usr/bin/env python3
"""
verification/verifier.py — NeuroPwn :: Verification :: verify_poc_bundle
===========================================================================

Role
----
Implements the `verify_poc_bundle` internal tool (see
config/internal_tool_schemas.json for the full request/response contract).
Called by verifier_agent (agents/verifier_agent.md, Section 1 step 5) as the
second half of its Prove-or-Suppress verification: given a bundle saved by
`capture_poc_bundle` (verification/poc_bundler.py), this module independently
REPLAYS the exact same request -- a fresh, separate run_curl call, never a
reuse of the originally-saved response -- and checks whether the finding's
`confirmation_marker` reproduces. This is the concrete mechanism behind the
7-Question Gate's "Deterministic Signal?" question
(agents/verifier_agent.md Section 2, question 5).

Same hard rule as poc_bundler.py: this module never makes a raw HTTP request
itself. It replays through the same injected `ToolCaller` interface (see
poc_bundler.ToolCaller / poc_bundler.MockToolCaller), so the replay passes
through the identical scope/rate-limit/audit path as the original capture.

This module intentionally does NOT assign PROVEN/REFUTED/UNPROVEN/
INCONCLUSIVE -- that verdict is verifier_agent's own job (it combines this
tool's `reproduced` boolean with Always-Rejected screening and the rest of
the 7-Question Gate). verify_poc_bundle only reports facts.

Decoupling: standard library only. No third-party packages.

CLI
---
    python verifier.py --demo
        Runs capture_poc_bundle + verify_poc_bundle back to back against
        MockToolCaller, so you can see a full capture -> replay round trip
        without any live target, MCP server, or orchestrator.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

# verifier.py deliberately reuses poc_bundler's redaction/HTTP-reconstruction
# helpers and ToolCaller interface rather than duplicating them -- "verify"
# is a second step on top of "capture", not a parallel, independent module.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import poc_bundler as pb  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
EVIDENCE_ROOT = pb.EVIDENCE_ROOT
_FORBIDDEN_REPLAY_KEYS = frozenset({"approve", "approved", "approval_id", "force", "scope", "engagement_id"})


def _resolve_safe_bundle_dir(evidence_bundle_path: Any) -> Path:
    """Resolve evidence_bundle_path strictly inside data/evidence/ without traversal or symlinks."""
    if not isinstance(evidence_bundle_path, str) or not evidence_bundle_path.strip():
        raise ValueError("evidence_bundle_path must be a non-empty relative path")
    raw = evidence_bundle_path.strip()
    if "\\" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("evidence_bundle_path contains unsafe characters")
    candidate = Path(raw)
    if candidate.is_absolute() or (candidate.parts and ":" in candidate.parts[0]) or ".." in candidate.parts:
        raise ValueError("evidence_bundle_path must be a relative path without '..'")
    joined = PROJECT_ROOT / candidate
    pb.ensure_no_symlinks_to(PROJECT_ROOT, joined)
    resolved = joined.resolve()
    evidence_root_resolved = EVIDENCE_ROOT.resolve()
    if not resolved.is_relative_to(evidence_root_resolved) or resolved == evidence_root_resolved:
        raise ValueError("evidence_bundle_path escapes data/evidence/")
    return resolved


def _load_bundle_meta(evidence_bundle_path: str) -> Dict[str, Any]:
    bundle_dir = _resolve_safe_bundle_dir(evidence_bundle_path)
    meta_path = bundle_dir / "meta.json"
    pb.ensure_no_symlinks_to(PROJECT_ROOT.resolve(), meta_path)
    if not meta_path.is_file():
        raise FileNotFoundError(f"no meta.json at {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or not isinstance(meta.get("replay_arguments"), dict):
        raise ValueError("invalid bundle meta.json: missing replay_arguments object")
    if any(k in _FORBIDDEN_REPLAY_KEYS for k in meta["replay_arguments"]):
        raise ValueError("unsafe replay_arguments in bundle meta.json")
    return meta


def _load_original_response(evidence_bundle_path: str) -> str:
    bundle_dir = _resolve_safe_bundle_dir(evidence_bundle_path)
    resp_path = bundle_dir / "response.http"
    pb.ensure_no_symlinks_to(PROJECT_ROOT.resolve(), resp_path)
    if not resp_path.is_file():
        raise FileNotFoundError(f"no response.http at {resp_path}")
    return resp_path.read_text(encoding="utf-8")


def _replay(call_tool: "pb.ToolCaller", replay_arguments: Dict[str, Any]) -> Dict[str, Any]:
    """One fresh run_curl call, redacted the same way poc_bundler does, so a
    hash/content comparison between original and replay is apples-to-apples.
    Returns {status, redacted_response_http, response_sha256, error, approval}.
    """
    result = call_tool("run_curl", replay_arguments)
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
        return {
            "status": status,
            "redacted_response_http": None,
            "response_sha256": None,
            "error": err_msg,
            "approval": approval_obj,
            "approval_id": approval_id,
        }
    if status not in pb._SUCCESS_LIKE:
        err = result.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else str(err)
        return {
            "status": status,
            "redacted_response_http": None,
            "response_sha256": None,
            "error": msg or f"run_curl returned status={status!r}",
            "approval": None,
            "approval_id": None,
        }

    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    raw_headers = data.get("response_headers") if data.get("response_headers") is not None else (data.get("headers") or {})
    if not isinstance(raw_headers, dict):
        raw_headers = {}
    raw_body = data.get("body_excerpt") if data.get("body_excerpt") is not None else data.get("body")
    body_text = raw_body if isinstance(raw_body, str) else ("" if raw_body is None else str(raw_body))
    resp_headers, _ = pb.redact_headers(raw_headers)
    resp_body, _ = pb.redact_body(body_text)
    response_http = pb.build_response_http(data.get("status_code", 0), resp_headers, resp_body)
    return {
        "status": status,
        "redacted_response_http": response_http,
        "response_sha256": pb.sha256_of(response_http),
        "error": None,
        "approval": None,
        "approval_id": None,
    }


def verify_poc_bundle(arguments: Dict[str, Any], call_tool: "pb.ToolCaller") -> Dict[str, Any]:
    """Implements the verify_poc_bundle tool. `arguments` must match
    config/internal_tool_schemas.json's verify_poc_bundle.request shape:
    {evidence_bundle_path, confirmation_marker, negative_control?}.
    """
    evidence_bundle_path = arguments.get("evidence_bundle_path")
    confirmation_marker = arguments.get("confirmation_marker")
    negative_control = arguments.get("negative_control")

    if not evidence_bundle_path or not confirmation_marker:
        return {
            "status": "invalid_input",
            "reproduced": False,
            "marker_in_original": None,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": None,
            "errors": ["verify_poc_bundle requires evidence_bundle_path and confirmation_marker"],
        }

    try:
        meta = _load_bundle_meta(evidence_bundle_path)
        original_response_http = _load_original_response(evidence_bundle_path)
    except ValueError as exc:
        return {
            "status": "invalid_input",
            "reproduced": False,
            "marker_in_original": None,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": None,
            "errors": [str(exc)],
        }
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        return {
            "status": "error",
            "reproduced": False,
            "marker_in_original": None,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": None,
            "errors": [str(exc)],
        }

    marker_in_original = confirmation_marker in original_response_http

    replay = _replay(call_tool, meta["replay_arguments"])
    if replay["status"] == "approval_required":
        out: Dict[str, Any] = {
            "status": "approval_required",
            "reproduced": False,
            "marker_in_original": marker_in_original,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": replay["approval"],
            "errors": [replay["error"] or "Human approval required"],
        }
        if replay.get("approval_id"):
            out["approval_id"] = replay["approval_id"]
        return out
    if replay["status"] not in pb._SUCCESS_LIKE:
        return {
            "status": replay["status"],
            "reproduced": False,
            "marker_in_original": marker_in_original,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": None,
            "errors": [replay["error"]],
        }

    marker_in_replay = confirmation_marker in replay["redacted_response_http"]

    baseline_checked = False
    baseline_clean: Optional[bool] = None
    if negative_control and negative_control.get("url"):
        baseline_checked = True
        control_args = {
            "url": negative_control["url"],
            "method": (negative_control.get("method") or "GET").upper(),
            "include_body": True,
        }
        if negative_control.get("headers"):
            control_args["headers"] = negative_control["headers"]
        if negative_control.get("body") and control_args["method"] not in ("GET", "HEAD", "OPTIONS"):
            control_args["body"] = negative_control["body"]
        control_replay = _replay(call_tool, control_args)
        if control_replay["status"] in pb._SUCCESS_LIKE:
            baseline_clean = confirmation_marker not in control_replay["redacted_response_http"]
        # If the control request itself fails, baseline_clean stays None --
        # we explicitly do NOT assume "clean" just because we couldn't check.

    reproduced = bool(marker_in_original and marker_in_replay)

    return {
        "status": replay["status"],
        "reproduced": reproduced,
        "marker_in_original": marker_in_original,
        "marker_in_replay": marker_in_replay,
        "baseline_checked": baseline_checked,
        "baseline_clean": baseline_clean,
        "fresh_response_sha256": replay["response_sha256"],
        "approval": None,
        "errors": [],
    }


# ---------------------------------------------------------------------------
# CLI / self-test
# ---------------------------------------------------------------------------

def _demo() -> None:
    print("=== capture_poc_bundle + verify_poc_bundle round trip demo ===\n")
    mock = pb.MockToolCaller(
        canned_body='{"error":"SQLITE_ERROR: near \\"SELECT\\"","session_token":"abc123supersecret"}',
        canned_status_code=500,
    )

    capture_result = pb.capture_poc_bundle(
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
    print("1) capture_poc_bundle result:")
    print(json.dumps(capture_result, indent=2))

    print("\n2) verify_poc_bundle result (fresh replay via the SAME mock, independently invoked):")
    verify_result = verify_poc_bundle(
        {
            "evidence_bundle_path": capture_result["evidence_bundle_path"],
            "confirmation_marker": "SQLITE_ERROR",
            "negative_control": {
                "method": "GET",
                "url": "http://localhost:3000/rest/products/search?q=benign",
            },
        },
        call_tool=mock,
    )
    print(json.dumps(verify_result, indent=2))
    print(f"\nTotal run_curl calls made across both tools: {len(mock.calls)} "
          f"(1 capture + 1 replay + 1 negative control = 3 expected)")


def main() -> None:
    parser = argparse.ArgumentParser(description="verify_poc_bundle (verification/verifier.py)")
    parser.add_argument("--demo", action="store_true", help="run a self-contained capture+verify demo")
    args = parser.parse_args()
    if args.demo:
        _demo()
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
