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
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Optional

try:
    from . import poc_bundler as pb
except ImportError:
    if str(Path(__file__).resolve().parent) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    import poc_bundler as pb  # type: ignore[no-redef]

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
EVIDENCE_ROOT = pb.EVIDENCE_ROOT


_FORBIDDEN_REPLAY_KEYS = frozenset({
    "approve", "approved", "approval_id", "force", "scope", "engagement_id"
})


def _resolve_confined_bundle_dir(evidence_bundle_path: str) -> Path:
    """Resolve evidence_bundle_path strictly inside EVIDENCE_ROOT; reject '..', abs paths, symlinks."""
    if not isinstance(evidence_bundle_path, str) or not evidence_bundle_path.strip():
        raise ValueError("evidence_bundle_path must be a non-empty relative path")
    raw = evidence_bundle_path.strip()
    if "\\" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("evidence_bundle_path contains unsafe characters")
    norm = raw.rstrip("/")
    if not norm:
        raise ValueError("evidence_bundle_path must be a non-empty relative path")
    rel = PurePosixPath(norm)
    if rel.is_absolute() or ":" in norm or ".." in rel.parts:
        raise PermissionError(f"unsafe evidence_bundle_path rejected: {evidence_bundle_path!r}")
    joined = PROJECT_ROOT.joinpath(*rel.parts)
    pb.ensure_no_symlinks_to(PROJECT_ROOT, joined)
    ev_resolved = EVIDENCE_ROOT.resolve()
    cand_resolved = joined.resolve()
    if not cand_resolved.is_relative_to(ev_resolved) or cand_resolved == ev_resolved:
        raise PermissionError(
            f"evidence_bundle_path must reside inside data/evidence/: {evidence_bundle_path!r}"
        )
    return cand_resolved


def _load_bundle_meta(bundle_dir: Path) -> Dict[str, Any]:
    meta_path = bundle_dir / "meta.json"
    pb.ensure_no_symlinks_to(PROJECT_ROOT.resolve(), meta_path)
    if not meta_path.is_file():
        raise FileNotFoundError(f"no regular meta.json in {bundle_dir.name}")
    parsed = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("replay_arguments"), dict):
        raise ValueError("invalid bundle meta.json: missing replay_arguments object")
    if any(k in _FORBIDDEN_REPLAY_KEYS for k in parsed["replay_arguments"]):
        raise ValueError("unsafe replay_arguments in bundle meta.json")
    return parsed


def _load_original_response(bundle_dir: Path) -> str:
    resp_path = bundle_dir / "response.http"
    pb.ensure_no_symlinks_to(PROJECT_ROOT.resolve(), resp_path)
    if not resp_path.is_file():
        raise FileNotFoundError(f"no regular response.http in {bundle_dir.name}")
    return resp_path.read_text(encoding="utf-8")


def _replay(call_tool: "pb.ToolCaller", replay_arguments: Dict[str, Any],
            *, bypass_dedup: bool = True) -> Dict[str, Any]:
    """One fresh run_curl call, redacted the same way poc_bundler does, so a
    hash/content comparison between original and replay is apples-to-apples.
    Returns {status, redacted_response_http, response_sha256, error, approval}.
    """
    call_args = dict(replay_arguments)
    method = str(call_args.get("method") or "GET").upper()
    # Prevent MCP 1-hour deduplication cache from short-circuiting read-only replay
    # while keeping approval-gated state-changing fingerprints unchanged.
    if bypass_dedup and method in ("GET", "HEAD", "OPTIONS") and "max_body_bytes" not in call_args:
        call_args["max_body_bytes"] = 19999

    result = call_tool("run_curl", call_args)
    if not isinstance(result, dict):
        result = {"status": "error", "error": "run_curl returned non-object result"}
    status = result.get("status", "error")

    if status == "approval_required":
        data_obj = result.get("data")
        approval_obj = (
            (data_obj.get("approval") if isinstance(data_obj, dict) else None)
            or result.get("approval")
        )
        return {
            "status": status,
            "redacted_response_http": None,
            "response_sha256": None,
            "error": None,
            "approval": approval_obj,
        }
    if status not in pb._SUCCESS_LIKE:
        err = result.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else str(err)
        if not msg and isinstance(result.get("errors"), list) and result["errors"]:
            msg = str(result["errors"][0])
        return {
            "status": status,
            "redacted_response_http": None,
            "response_sha256": None,
            "error": msg or f"run_curl returned status={status!r}",
            "approval": None,
        }

    status_code, raw_headers, raw_body = pb.extract_curl_response(result.get("data"))
    resp_headers, _ = pb.redact_headers(raw_headers)
    resp_body, _ = pb.redact_body(raw_body)
    response_http = pb.build_response_http(status_code, resp_headers, resp_body)
    return {
        "status": status,
        "redacted_response_http": response_http,
        "response_sha256": pb.sha256_of(response_http),
        "error": None,
        "approval": None,
    }


def verify_poc_bundle(arguments: Dict[str, Any], call_tool: "pb.ToolCaller") -> Dict[str, Any]:
    """Implements the verify_poc_bundle tool. `arguments` must match
    config/internal_tool_schemas.json's verify_poc_bundle.request shape:
    {evidence_bundle_path, confirmation_marker, negative_control?}.
    """
    if not isinstance(arguments, dict):
        return {
            "status": "invalid_input",
            "reproduced": False,
            "marker_in_original": None,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": None,
            "errors": ["verify_poc_bundle arguments must be an object"],
        }

    evidence_bundle_path = arguments.get("evidence_bundle_path")
    confirmation_marker = arguments.get("confirmation_marker")
    negative_control = arguments.get("negative_control")

    if (
        not isinstance(evidence_bundle_path, str)
        or not evidence_bundle_path.strip()
        or not isinstance(confirmation_marker, str)
        or not confirmation_marker
    ):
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
        bundle_dir = _resolve_confined_bundle_dir(evidence_bundle_path)
    except (PermissionError, ValueError) as exc:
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

    try:
        meta = _load_bundle_meta(bundle_dir)
        original_response_http = _load_original_response(bundle_dir)
    except (FileNotFoundError, OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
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
    rel_key = bundle_dir.relative_to(PROJECT_ROOT.resolve()).as_posix()
    replay_args = pb.get_live_replay_arguments(rel_key, meta["replay_arguments"])

    replay = _replay(call_tool, replay_args, bypass_dedup=True)
    if replay["status"] == "approval_required":
        appr = replay["approval"]
        appr_id = appr.get("approval_id") if isinstance(appr, dict) else None
        appr_errs = [f"human approval required ({appr_id})"] if appr_id else ["human approval required"]
        out: Dict[str, Any] = {
            "status": "approval_required",
            "reproduced": False,
            "marker_in_original": marker_in_original,
            "marker_in_replay": None,
            "baseline_checked": False,
            "baseline_clean": None,
            "fresh_response_sha256": None,
            "approval": appr,
            "errors": appr_errs,
        }
        if appr_id:
            out["approval_id"] = appr_id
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
