#!/usr/bin/env python3
"""
reporting/report_generator.py — NeuroPwn :: Reporting :: generate_reports
===========================================================================

Role
----
Implements the `generate_reports` internal tool (see
config/internal_tool_schemas.json for the full request/response contract).
Called by report_agent (agents/report_agent.md, Section 1 step 3) as the
final rendering step of its workflow.

Hard boundary (per report_agent.md's own workflow and
_shared_guardrails.md's Evidence-First Rule): this module is a PURE RENDERER.
It never queries findings.db itself, never invents a CVE ID, year, CVSS
score, or remediation text that isn't already present in `payload`, and
never silently drops a required field. report_agent is the one that calls
`query_findings_db` and assembles `payload` with ground truth already in it
(including the literal string "N/A (Not found in local CVE cache)" for an
unmatched CVE field, per report_agent.md Section 3) -- by the time `payload`
reaches this module, every fact in it must already be true.

Produces exactly the two files agents/report_agent.md Section 2 specifies:
  - data/reports/critical_executive_report.md
  - data/reports/secondary_findings_archive.md

Decoupling: standard library only. No third-party packages (no Jinja2 --
plain f-string/string-building templates, matching the rest of the project).

CLI
---
    python report_generator.py --demo
        Renders both reports from a small, self-contained sample payload
        (one critical PROVEN finding, one suppressed finding) so you can see
        real output files without needing findings.db or report_agent itself.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent          # NeuroPwn/reporting
PROJECT_ROOT = BASE_DIR.parent                       # NeuroPwn/
REPORTS_ROOT = PROJECT_ROOT / "data" / "reports"

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_EXECUTIVE_SEVERITIES = {"critical", "high"}
_ARCHIVE_SEVERITIES = {"medium", "low", "info"}


# ---------------------------------------------------------------------------
# Small rendering helpers (no third-party templating -- stdlib only)
# ---------------------------------------------------------------------------

def _escape_cell(value: Any) -> str:
    if value in (None, ""):
        return "—"
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("|", "\\|")


def _safe_fence(content: Any, lang: str = "") -> str:
    text = "" if content is None else str(content)
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}{lang}\n{text}\n{ticks}"


def _md_table(headers: List[str], rows: List[List[Any]]) -> str:
    lines = ["| " + " | ".join(_escape_cell(h) for h in headers) + " |",
             "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_escape_cell(c) for c in row) + " |")
    return "\n".join(lines)


def _fmt_steps(steps: List[str]) -> str:
    return "\n".join(f"{i+1}. {s}" for i, s in enumerate(steps or []))


def _finding_section(f: Dict[str, Any]) -> str:
    poc = f.get("poc") if isinstance(f.get("poc"), dict) else {}
    fid = f.get("finding_id") or "UNKNOWN-ID"
    title = f.get("title") or "Untitled Finding"
    sev = f.get("final_severity") or "info"
    return (
        f"### {fid} — {title}\n\n"
        f"**Metadata**\n\n"
        f"- Severity: `{sev}`\n"
        f"- CVSS Score: {f.get('cvss', 'N/A')}\n"
        f"- CVE ID: {f.get('cve_id', 'N/A (Not found in local CVE cache)')}\n"
        f"- CVE Publication Year: {f.get('published_year', 'N/A')}\n"
        f"- CWE ID: {f.get('cwe_id') or 'N/A'}\n"
        f"- MITRE ATT&CK Technique: {f.get('mitre_technique') or 'N/A'}\n"
        f"- Affected Endpoint/Service: `{f.get('affected_endpoint', 'N/A')}`\n\n"
        f"**Summary & Business Impact**\n\n{f.get('business_impact', '')}\n\n"
        f"**Steps to Reproduce**\n\n{_fmt_steps(f.get('steps_to_reproduce', []))}\n\n"
        f"**Verified Proof of Concept**\n\n"
        f"{_safe_fence(poc.get('request_excerpt', ''), 'http')}\n\n"
        f"{_safe_fence(poc.get('response_excerpt', ''), 'http')}\n\n"
        f"Replayable command:\n{_safe_fence(poc.get('curl_command', ''), 'bash')}\n\n"
        f"- Evidence bundle: `{poc.get('evidence_bundle_path', '')}`\n"
        f"- Response SHA-256: `{poc.get('response_sha256', '')}`\n\n"
        f"**Offensive Context:** {f.get('offensive_context', '')}\n\n"
        f"**Defensive Context (Detection):** {f.get('defensive_context', '')}\n\n"
        f"**Remediation**\n\n{f.get('remediation', '')}\n"
    )


# ---------------------------------------------------------------------------
# generate_reports
# ---------------------------------------------------------------------------

def _resolve_output_dir(output_dir: str | Path | None) -> Path:
    """Resolve optional report subdirectory strictly inside REPORTS_ROOT."""
    if not output_dir:
        return REPORTS_ROOT
    base = REPORTS_ROOT.resolve()
    raw = str(output_dir).strip()
    if not raw or "\\" in raw:
        raise ValueError(f"unsafe report output_dir rejected: {output_dir!r}")
    candidate_path = Path(raw)
    if candidate_path.is_absolute() or ".." in candidate_path.parts or ":" in raw:
        raise ValueError(f"report output_dir must be a relative path under data/reports: {output_dir!r}")
    resolved = (base / candidate_path).resolve()
    if not resolved.is_relative_to(base):
        raise ValueError(f"report output_dir escaped data/reports: {output_dir!r}")
    return resolved


def generate_reports(payload: Dict[str, Any], *, output_dir: str | Path | None = None) -> Dict[str, Any]:
    """Implements the generate_reports tool. `payload` must match
    config/internal_tool_schemas.json's generate_reports.request shape:
    {engagement, proven_findings[], suppressed_findings[]}.
    """
    errors: List[str] = []
    if not isinstance(payload, dict):
        return {
            "status": "error",
            "executive_report_path": None,
            "secondary_archive_path": None,
            "counts_by_severity": {s: 0 for s in _SEVERITY_ORDER + ["suppressed"]},
            "errors": ["generate_reports payload must be an object"],
        }
    engagement = payload.get("engagement") if isinstance(payload.get("engagement"), dict) else {}
    raw_proven = payload.get("proven_findings")
    raw_suppressed = payload.get("suppressed_findings")
    if (raw_proven is not None and not isinstance(raw_proven, list)) or (
        raw_suppressed is not None and not isinstance(raw_suppressed, list)
    ):
        return {
            "status": "error",
            "executive_report_path": None,
            "secondary_archive_path": None,
            "counts_by_severity": {s: 0 for s in _SEVERITY_ORDER + ["suppressed"]},
            "errors": ["proven_findings and suppressed_findings must be arrays"],
        }
    proven = [item for item in (raw_proven or []) if isinstance(item, dict)]
    suppressed = [item for item in (raw_suppressed or []) if isinstance(item, dict)]

    if not engagement.get("target"):
        return {
            "status": "error",
            "executive_report_path": None,
            "secondary_archive_path": None,
            "counts_by_severity": {s: 0 for s in _SEVERITY_ORDER + ["suppressed"]},
            "errors": ["generate_reports requires payload.engagement.target"],
        }

    counts = {s: 0 for s in _SEVERITY_ORDER}
    exec_findings: List[Dict[str, Any]] = []
    archive_findings: List[Dict[str, Any]] = []
    for idx, f in enumerate(proven):
        for req_key in ("finding_id", "title", "final_severity"):
            if not f.get(req_key):
                errors.append(f"proven_findings[{idx}] missing {req_key!r}")
        sev = str(f.get("final_severity") or "info").lower()
        if sev not in counts:
            errors.append(
                f"finding {f.get('finding_id') or idx} has unrecognized final_severity {sev!r}; counted as info"
            )
            sev = "info"
        normalized_f = {**f, "final_severity": sev}
        counts[sev] += 1
        if sev in _EXECUTIVE_SEVERITIES:
            exec_findings.append(normalized_f)
        else:
            archive_findings.append(normalized_f)
    counts["suppressed"] = len(suppressed)

    try:
        target_dir = _resolve_output_dir(output_dir or payload.get("output_dir"))
    except ValueError as exc:
        return {
            "status": "error",
            "executive_report_path": None,
            "secondary_archive_path": None,
            "counts_by_severity": {s: 0 for s in _SEVERITY_ORDER + ["suppressed"]},
            "errors": [str(exc)],
        }
    target_dir.mkdir(parents=True, exist_ok=True)

    # ---- Report 1: critical_executive_report.md -----------------------
    exec_lines = [
        "# NeuroPwn — Critical Executive Report",
        "",
        "## 1. Engagement Overview",
        "",
        f"- Target: `{engagement.get('target')}`",
        f"- Date: {engagement.get('date', 'N/A')}",
        f"- Scope: {engagement.get('scope_summary', 'N/A')}",
        "",
    ]
    if not exec_findings:
        exec_lines.append(
            "No Critical or High severity findings were independently proven "
            "during this engagement. See the Secondary Findings Archive for "
            "lower-severity verified items and the full anti-hallucination "
            "audit log of suppressed candidates."
        )
    else:
        exec_lines.append("## 2. Executive Findings Summary\n")
        exec_lines.append(_md_table(
            ["ID", "Title", "Severity", "CVE ID", "Published Year", "CVSS", "Endpoint / Service", "Status"],
            [[f.get("finding_id", "UNKNOWN-ID"), f.get("title", "Untitled Finding"), f.get("final_severity", "info"),
              f.get("cve_id", "N/A"), f.get("published_year", "N/A"),
              f.get("cvss", "N/A"), f.get("affected_endpoint", "N/A"), "PROVEN"]
             for f in exec_findings],
        ))
        exec_lines.append("\n## 3. Detailed Critical & High Findings\n")
        for f in exec_findings:
            exec_lines.append(_finding_section(f))
    executive_report_path = target_dir / "critical_executive_report.md"
    executive_report_path.write_text("\n".join(exec_lines) + "\n", encoding="utf-8", newline="\n")

    # ---- Report 2: secondary_findings_archive.md -----------------------
    arch_lines = [
        "# NeuroPwn — Secondary Findings Archive",
        "",
        "## Engagement Overview",
        "",
        f"- Target: `{engagement.get('target')}`",
        f"- Date: {engagement.get('date', 'N/A')}",
        f"- Scope: {engagement.get('scope_summary', 'N/A')}",
        "",
        "## 1. Medium, Low & Informational Verified Findings",
        "",
    ]
    if not archive_findings:
        arch_lines.append("No Medium/Low/Info findings were independently proven.\n")
    else:
        arch_lines.append(_md_table(
            ["ID", "Title", "Severity", "Endpoint / Service", "Remediation"],
            [[f.get("finding_id", "UNKNOWN-ID"), f.get("title", "Untitled Finding"), f.get("final_severity", "info"),
              f.get("affected_endpoint", "N/A"), f.get("remediation", "N/A")]
             for f in archive_findings],
        ))

    attack_surface = engagement.get("attack_surface") or {}
    arch_lines.append("\n## 2. Attack Surface Inventory\n")
    if attack_surface:
        arch_lines.append(_safe_fence(json.dumps(attack_surface, indent=2), "json"))
    else:
        arch_lines.append("No attack-surface inventory was provided for this engagement.")

    arch_lines.append("\n## 3. Anti-Hallucination Audit Log (Suppressed Candidates)\n")
    if not suppressed:
        arch_lines.append("No candidates were suppressed — every candidate finding reached a "
                           "PROVEN verdict or none were raised.\n")
    else:
        arch_lines.append(_md_table(
            ["Finding ID", "Title", "Raw Tool", "Verdict", "Rejection Reason"],
            [[s.get("finding_id"), s.get("title"), s.get("raw_tool"),
              s.get("verdict"), s.get("rejection_reason")]
             for s in suppressed],
        ))
    secondary_archive_path = target_dir / "secondary_findings_archive.md"
    secondary_archive_path.write_text("\n".join(arch_lines) + "\n", encoding="utf-8", newline="\n")

    return {
        "status": "success",
        "executive_report_path": executive_report_path.relative_to(PROJECT_ROOT).as_posix(),
        "secondary_archive_path": secondary_archive_path.relative_to(PROJECT_ROOT).as_posix(),
        "counts_by_severity": counts,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# CLI / self-test
# ---------------------------------------------------------------------------

def _demo() -> None:
    print("=== generate_reports demo (sample payload, no findings.db needed) ===\n")
    sample_payload = {
        "engagement": {
            "target": "http://localhost:3000",
            "scope_summary": "localhost, 127.0.0.1 — local lab engagement",
            "date": "2026-12-05",
            "attack_surface": {"hosts": ["localhost"], "open_ports": [3000], "technologies": ["Node.js", "Express"]},
        },
        "proven_findings": [
            {
                "finding_id": "WEB-001",
                "title": "SQL Injection via product search",
                "final_severity": "high",
                "cve_id": "N/A (Not found in local CVE cache)",
                "published_year": "N/A",
                "cvss": 8.2,
                "cwe_id": "CWE-89",
                "mitre_technique": "T1190",
                "affected_endpoint": "/rest/products/search?q=",
                "business_impact": "An unauthenticated user can extract arbitrary database rows via the q parameter.",
                "steps_to_reproduce": [
                    "Send GET /rest/products/search?q=%27 to the target.",
                    "Observe a SQLITE_ERROR reflecting the injected quote.",
                ],
                "poc": {
                    "request_excerpt": "GET /rest/products/search?q=%27 HTTP/1.1",
                    "response_excerpt": "HTTP/1.1 500\\n{\"error\":\"SQLITE_ERROR...\"}",
                    "curl_command": 'curl -i "http://localhost:3000/rest/products/search?q=%27"',
                    "evidence_bundle_path": "data/evidence/poc_WEB-001/",
                    "response_sha256": "fd432f81ff7f7f8b7ae40ddb6fcf9b5769509cce72e23e3367635093eca58393",
                },
                "offensive_context": "No authentication required; exploitable from the public internet.",
                "defensive_context": "Alert on SQL error strings in HTTP responses; WAF rule for quote characters in q param.",
                "remediation": "Use parameterized queries / an ORM; never concatenate user input into SQL.",
            }
        ],
        "suppressed_findings": [
            {
                "finding_id": "VULN-002",
                "title": "Missing X-Frame-Options header",
                "raw_tool": "run_nikto",
                "verdict": "REFUTED",
                "rejection_reason": "Always-rejected rule #1: missing header on public landing page, no chained impact demonstrated.",
            }
        ],
    }
    result = generate_reports(sample_payload)
    print(json.dumps(result, indent=2))
    print("\n--- critical_executive_report.md ---\n")
    print((PROJECT_ROOT / result["executive_report_path"]).read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="generate_reports (reporting/report_generator.py)")
    parser.add_argument("--demo", action="store_true", help="render both reports from a sample payload")
    args = parser.parse_args()
    if args.demo:
        _demo()
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
