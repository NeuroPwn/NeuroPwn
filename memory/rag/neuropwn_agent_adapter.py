"""Owned deterministic compatibility adapter, not a replacement AI orchestrator.

The protected team parser/wrapper remains unchanged. Consumers must explicitly
select this adapter; no globals or protected dispatch functions are patched.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from memory.rag import cve_agent_interface as team
from memory.rag.contracts import ToolCallValidationError, validate_tool_call
from memory.rag.server import configure_utf8_stdio

IDENTIFIER_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d+)\b", re.I)
MockLLM = team.MockLLM  # Existing callers may supply it; this adapter calls no LLM.


def parse_target(raw_target):
    raw = raw_target.strip() if isinstance(raw_target, str) else ""
    result = dict(
        raw=raw,
        technology="",
        version="",
        canonical="",
        query="",
        dynamic_context=[],
        is_cve_lookup=False,
        cve_id=None,
        error=None,
    )
    if not raw:
        result["error"] = "empty_target: technology or an identifier is required"
        return result
    identifiers = list(dict.fromkeys(x.upper() for x in IDENTIFIER_RE.findall(raw)))
    if len(identifiers) == 1 and identifiers[0].startswith("CVE-"):
        result.update(cve_id=identifiers[0], is_cve_lookup=True)
    product_text = IDENTIFIER_RE.sub(" ", raw).strip()
    if identifiers and not product_text:
        result.update(
            canonical=identifiers[0] if len(identifiers) == 1 else "unknown",
            query=raw,
            is_cve_lookup=len(identifiers) == 1 and identifiers[0].startswith("CVE-"),
            cve_id=identifiers[0]
            if len(identifiers) == 1 and identifiers[0].startswith("CVE-")
            else None,
        )
        return result
    if re.match(r"^[vV](?=\d)", product_text) and team.VERSION_RE.fullmatch(
        product_text[1:]
    ):
        product_text = product_text[1:]
    if team.VERSION_RE.fullmatch(product_text):
        result["error"] = "Missing Context: Technology name is mandatory"
        return result
    versions = list(team.VERSION_RE.finditer(product_text))
    match = next(
        (x for x in versions if "." in x.group(0)), versions[0] if versions else None
    )
    version = match.group(0) if match else ""
    words_text = (
        product_text[: match.start()] + " " + product_text[match.end() :]
        if match
        else product_text
    )
    words = [
        re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", word)
        for word in words_text.split()
    ]
    words = [word for word in words if word and word.lower() not in team._NOISE_WORDS]
    if not any(re.search(r"[A-Za-z]", word) for word in words):
        result["error"] = "Missing Context: Technology name is mandatory"
        return result
    probe = " ".join(words).lower()
    alias = next(
        (
            key
            for key in sorted(team.TECH_ALIASES, key=len, reverse=True)
            if re.search(r"(?<!\w)" + re.escape(key) + r"(?!\w)", probe)
        ),
        "",
    )
    consumed = alias.split() if alias else [words[0].lower()]
    technology = []
    context = []
    for word in words:
        if word.lower() in consumed:
            consumed.remove(word.lower())
            technology.append(word)
        else:
            context.append(word)
    result.update(
        technology=" ".join(technology),
        canonical=team.TECH_ALIASES.get(alias) or " ".join(technology).title(),
        version=version,
        dynamic_context=context,
    )
    # Recon metadata must not turn a product lookup into a weakness question.
    result["query"] = (
        raw
        if identifiers
        else " ".join(x for x in (result["canonical"], version) if x).lower()
    )
    return result


def plan_tool_call(parsed, options=None):
    if options is not None and not isinstance(options, dict):
        raise ToolCallValidationError("options must be an object")
    options = options or {}
    supplied = options.get("dynamic_context") or []
    if isinstance(supplied, str):
        supplied = [supplied]
    if not isinstance(supplied, (list, tuple)):
        raise ToolCallValidationError("dynamic_context must be a list")
    context = list(dict.fromkeys([*(parsed.get("dynamic_context") or []), *supplied]))
    call = {
        "tool": "cve_rag_search",
        "arguments": {
            "technology": parsed.get("canonical") or parsed.get("technology", ""),
            "version": parsed.get("version", ""),
            "query": parsed.get("query", ""),
            "dynamic_context": context[:10],
            "max_results": options.get("max_results", 10),
            "include_exploits": options.get("include_exploits", True),
        },
    }
    return validate_tool_call(call)


def _load_mcp_tool():
    from memory.rag import remote_client

    return remote_client


class CVEAgentAdapter:
    def __init__(self, llm=None, persona_path=None, skill_path=None, db_path=None):
        self.db_path = db_path

    def generate_tool_call(self, target, options=None):
        parsed = parse_target(target)
        result = {
            "parsed": parsed,
            "tool_call": None,
            "error": parsed["error"],
            "generation_source": "deterministic-adapter-no-llm",
            "raw_output": "",
        }
        if result["error"]:
            return result
        try:
            result["tool_call"] = plan_tool_call(parsed, options)
        except (ToolCallValidationError, TypeError, ValueError) as exc:
            result["error"] = str(exc)
        return result

    def run(self, target, options=None):
        return self.handle_orchestrator_request({"target": target, "options": options})

    def handle_orchestrator_request(self, request):
        started = time.perf_counter()
        target = request.get("target", "")
        generated = self.generate_tool_call(target, request.get("options"))
        output = {
            "agent": "cve_rag_agent",
            "task_id": request.get("task_id") or "TASK-" + uuid.uuid4().hex[:8],
            "target": target,
            "tool_call": generated["tool_call"],
            "tool_response": None,
            "findings": [],
            "no_data": True,
            "confidence": "none",
            "sources": [],
            "audit": [
                {
                    "phase": "adapter",
                    "message": "Deterministic compatibility component; no AI loop or exposure verification",
                }
            ],
        }
        if generated["error"]:
            output.update(
                status="failed", error=generated["error"], errors=[generated["error"]]
            )
        else:
            response = _load_mcp_tool().execute_tool_call(
                generated["tool_call"], db_path=self.db_path
            )
            findings = team.CVEAgentInterface.build_findings(response)
            failed = response.get("status") == "error"
            confidence = (
                "none"
                if failed
                else "no_data"
                if not findings
                else "tool-verified"
                if all(x.get("version_match") is True for x in findings)
                else "version-unverified"
            )
            output.update(
                status="failed" if failed else "completed",
                tool_response=response,
                findings=findings,
                no_data=not findings,
                confidence=confidence,
                sources=[] if failed else ["native-intelligence"],
            )
            if failed:
                error = response.get("error") or "RAG tool failed"
                output.update(error=error, errors=[error])
            elif (
                response.get("meta", {}).get("search_mode") == "broad"
                and not generated["tool_call"]["arguments"]["version"]
            ):
                output.update(
                    action_required="Request Recon Agent to fingerprint exact version",
                    recommended_next_agent="recon_agent",
                )
        output["timings"] = {
            "total_ms": round((time.perf_counter() - started) * 1000, 2)
        }
        return output


CVEAgentInterface = CVEAgentAdapter  # Compatibility spelling in this NEW module only.


def main():
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target")
    parser.add_argument("--request")
    parser.add_argument("--db")
    parser.add_argument("--tool-call-only", action="store_true")
    parser.add_argument(
        "--llm", choices=["mock"], help="Compatibility flag; no LLM is called"
    )
    args = parser.parse_args()
    adapter = CVEAgentAdapter(db_path=args.db)
    request = json.loads(args.request) if args.request else {"target": args.target}
    if args.tool_call_only:
        result = adapter.generate_tool_call(
            request.get("target"), request.get("options")
        )
        print(json.dumps(result["tool_call"], ensure_ascii=False))
        return bool(result["error"])
    result = adapter.handle_orchestrator_request(request)
    print(json.dumps(result, ensure_ascii=False))
    return result["status"] == "failed"


if __name__ == "__main__":
    raise SystemExit(main())
