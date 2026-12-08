
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_server.parsers import ParseContext

MAX_FINDINGS = 500
MAX_LINES = 2000


def parse_nuclei_jsonl(stdout: str, stderr: str, context: ParseContext) -> dict[str, Any]:
    from mcp_server.parsers import ParseError

    if not isinstance(stdout, str):
        raise ParseError("nuclei output must be raw JSONL text.")

    findings: list[dict[str, Any]] = []
    skipped = 0
    for line in stdout.splitlines()[:MAX_LINES]:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        entry = {
            "template_id": obj.get("template-id") or obj.get("templateID"),
            "name": info.get("name"),
            "severity": info.get("severity"),
            "type": obj.get("type"),
            "host": obj.get("host"),
            "matched_at": obj.get("matched-at") or obj.get("matched_at"),
            "timestamp": obj.get("timestamp"),
        }
        findings.append({k: v for k, v in entry.items() if isinstance(v, str)})
        if len(findings) >= MAX_FINDINGS:
            break

    return {"findings": findings, "count": len(findings), "skipped_lines": skipped}


__all__ = ["parse_nuclei_jsonl"]
