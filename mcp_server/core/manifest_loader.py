"""Line-by-line JSONL loader for tools.jsonl producing LoadedTool and ManifestIssue."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from mcp_server.core.models import ToolManifest


@dataclass(frozen=True)
class LoadedTool:
    """Validated tool manifest plus line metadata and canonical SHA-256 hash."""

    manifest: ToolManifest
    line_no: int
    raw_canonical_json: str
    manifest_hash: str


@dataclass(frozen=True)
class ManifestIssue:
    """Non-fatal error recorded for an invalid line in tools.jsonl."""

    line_no: int
    tool_name: str | None
    message: str


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ())) or "<root>"
        msg = err.get("msg", "validation error")
        parts.append(f"{loc}: {msg}")
    return "; ".join(parts)[:300]


def load_manifest_file(path: Path) -> tuple[list[LoadedTool], list[ManifestIssue]]:
    """Load tools.jsonl line by line without aborting on individual bad lines."""
    if not path.exists():
        return [], [
            ManifestIssue(
                line_no=0,
                tool_name=None,
                message=f"manifest file not found: {path.name}",
            )
        ]

    raw_text = path.read_text(encoding="utf-8-sig")
    loaded: list[LoadedTool] = []
    issues: list[ManifestIssue] = []

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        try:
            raw_obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            issues.append(
                ManifestIssue(
                    line_no=line_no,
                    tool_name=None,
                    message=f"line {line_no}: invalid JSON ({exc.msg})",
                )
            )
            continue

        if not isinstance(raw_obj, dict):
            issues.append(
                ManifestIssue(
                    line_no=line_no,
                    tool_name=None,
                    message=f"line {line_no}: manifest entry must be a JSON object",
                )
            )
            continue

        raw_name = raw_obj.get("name")
        candidate_name = raw_name if isinstance(raw_name, str) else None

        try:
            manifest = ToolManifest.model_validate(raw_obj)
        except ValidationError as exc:
            issues.append(
                ManifestIssue(
                    line_no=line_no,
                    tool_name=candidate_name,
                    message=(
                        f"line {line_no} ({candidate_name or 'unknown'}): "
                        f"{_format_validation_error(exc)}"
                    ),
                )
            )
            continue

        canonical = json.dumps(
            raw_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        manifest_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        loaded.append(
            LoadedTool(
                manifest=manifest,
                line_no=line_no,
                raw_canonical_json=canonical,
                manifest_hash=manifest_hash,
            )
        )

    return loaded, issues
