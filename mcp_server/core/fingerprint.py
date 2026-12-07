"""Canonical execution fingerprinting and target_key helpers (MASTER 5.5, 5.11)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from mcp_server.core.models import InputType, ToolManifest
from mcp_server.core.scope_checker import parse_target, parse_url


def _canonicalize_inputs(normalized_inputs: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in normalized_inputs.items():
        if isinstance(val, Mapping):
            # Canonicalize headers-like dicts as sorted [lower_name, value] pairs (A3).
            out[key] = sorted(
                ([str(k).lower(), v] for k, v in val.items()),
                key=lambda pair: pair[0],
            )
        else:
            out[key] = val
    return out


def compute(
    engagement_id: str,
    tool: str,
    normalized_inputs: Mapping[str, Any],
) -> str:
    """Compute SHA-256 hex digest of canonical JSON (engagement_id, tool, inputs)."""
    canonical_payload = {
        "engagement_id": engagement_id,
        "tool": tool,
        "inputs": _canonicalize_inputs(normalized_inputs),
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def target_key(manifest: ToolManifest, normalized_inputs: Mapping[str, Any]) -> str:
    """Extract normalized host of the first target or url input defined in manifest."""
    for input_def in manifest.inputs:
        if input_def.name not in normalized_inputs:
            continue
        val = normalized_inputs[input_def.name]
        if input_def.type == InputType.URL:
            return parse_url(str(val)).host
        if input_def.type == InputType.TARGET:
            return parse_target(str(val), allow_cidr=bool(input_def.allow_cidr)).host
    return ""
