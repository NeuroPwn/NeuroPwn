"""Focused host adapter correction; native retrieval/storage remain unchanged."""

from __future__ import annotations

import atexit
import hashlib
import importlib.util
import json
import re
import sys
import threading
from pathlib import Path
from typing import Any

from ._runtime import RuntimeSettings, RuntimeUnavailable
from .contracts import (
    STRICT_RESULT_CAP,
    TOOL_NAME,
    ToolCallValidationError,
    validate_tool_call,
)

# This is the verified original adapter, not an altered expected asset pin.
ORIGINAL_ADAPTER_SHA256 = (
    "074c2542b98dc9642b3b74ed089ca81fcf236808b80928ea8e7576c70701fda6"
)
_original_path = Path(__file__).resolve().with_name("_native_adapter.py")
if (
    _original_path == Path(__file__).resolve()
    or hashlib.sha256(_original_path.read_bytes()).hexdigest()
    != ORIGINAL_ADAPTER_SHA256
):
    raise RuntimeUnavailable(
        "Preserved adapter binding changed; refusing an unreviewed implementation"
    )
_name = __package__ + "._preserved_rag_engine"
if _name not in sys.modules:
    _spec = importlib.util.spec_from_file_location(_name, _original_path)
    _original = importlib.util.module_from_spec(_spec)
    sys.modules[_name] = _original
    _spec.loader.exec_module(_original)
else:
    _original = sys.modules[_name]
_project_record = _original._project_record  # Preserve this original private helper.

_INVENTORY_WORDS = frozenset(
    "known vulnerability vulnerabilities vulnerable cve cves advisory advisories security bulletin bulletins record records issue issues risk risks affect affected affecting unaffected applicability applicable version versions product software patch patched patches fix fixed release releases upgrade upgrades update updates this that my our the a an for of to in on at and or is are does do has have any all list find show search check tell me about information what which please affecting affects inventory".split()
)


def _product_inventory(text, technology, version, classified):
    """Conservative adapter intent gate, not a retrieval/ranking implementation.

    Residual technical/weakness terms require question-specific native evidence;
    a version word alone must not authorize a generic product CVE fallback.
    """
    if classified["identifiers"]:
        return False
    words = re.findall(r"[a-z0-9_.-]+", text.casefold())
    context = set(
        re.findall(r"[a-z0-9_.-]+", technology.casefold() + " " + version.casefold())
    )
    return bool(words) and all(
        word in context or word in _INVENTORY_WORDS for word in words
    )


def _dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _qualify(product, selected, lookup_state):
    vendors = {str(m["vendor"]).casefold() for m in selected if m.get("vendor")}
    ambiguous = bool(product.get("identity_ambiguous")) or len(vendors) > 1
    complete = (
        product.get("candidate_limit_reached") is False
        and not ambiguous
        and lookup_state != "conflicting_evidence"
    )
    statuses = {m.get("applicability") for m in selected}
    if complete and statuses == {"affected"}:
        return True, ambiguous
    if complete and statuses == {"not_affected"}:
        return False, ambiguous
    return "unverified", ambiguous


def _scoped_projection(record, technology, matches, vm):
    row, detail = _project_record(record, technology, matches, vm)
    # Select only original affected expressions bound to the scoped native
    # matches by assertion ID and exact recorded conditions. No range parsing,
    # version evaluator, identity matcher or ranking is reimplemented here.
    bindings = {
        (m.get("assertion_id"), json.dumps(m.get("conditions", {}), sort_keys=True))
        for m in matches
        if m.get("assertion_id")
    }
    expressions = []
    for assertion in record.get("assertions", []):
        for affected in assertion.get("affected", []):
            raw = affected.get("raw_json", "{}")
            try:
                conditions = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError):
                continue
            if (
                assertion.get("id"),
                json.dumps(conditions, sort_keys=True),
            ) in bindings and affected.get("version_expression"):
                expressions.append(str(affected["version_expression"]))
    for match in matches:
        if match.get("record_type") in {"advisory", "package_advisory"} and match.get(
            "conditions", {}
        ).get("ranges"):
            expressions.append(
                json.dumps(
                    match["conditions"]["ranges"], ensure_ascii=False, sort_keys=True
                )
            )
    row["affected_versions"] = " ; ".join(dict.fromkeys(expressions))
    row["affected_product"] = " ; ".join(
        dict.fromkeys(str(m["product"]) for m in matches if m.get("product"))
    )
    detail["projection_notes"] = [
        n
        for n in detail["projection_notes"]
        if not n.startswith("affected_versions is a source-expression projection")
    ]
    detail["projection_notes"].append(
        "affected_versions includes only recorded expressions bound to the native product-scoped selected rows; bounded/ambiguous evidence is not complete applicability. Full all-product source records remain on the host through unchanged native APIs."
    )
    if not expressions:
        detail["projection_notes"].append(
            "No directly bound affected expression was projected; inspect the preserved scoped source conditions rather than inferring a range."
        )
    return row, detail


class RagEngine(_original.RagEngine):
    def search(self, args: dict[str, Any]) -> dict[str, Any]:
        from intelligence.retrieval.query import classify_query

        cap = min(args["max_results"], STRICT_RESULT_CAP)
        q = args["query"]
        version = args["version"]
        technology = args["technology"]
        classified = classify_query(q)
        identifiers = classified["identifiers"]
        single_cve = len(identifiers) == 1 and identifiers[0].startswith("CVE-")
        inventory = _product_inventory(q, technology, version, classified)
        self._local.calls = []
        notes = []
        records = []
        lookup_states = {}
        query_payload = {}
        product = {}
        scoped = {}
        route = (
            "exact_cve"
            if single_cve
            else "native_identifiers"
            if identifiers
            else "product_inventory"
            if inventory
            else "question_evidence"
        )
        self._local.phase2_route = {
            "route": route,
            "single_cve": single_cve,
            "version_supplied": bool(version),
        }

        def lookup(identifier):
            payload = self.cve_lookup(identifier)
            lookup_states[identifier] = payload.get("evidence_state")
            notes.append(
                "Native CVE lookup qualification for "
                + identifier
                + ": "
                + _dump(
                    {
                        k: payload.get(k)
                        for k in (
                            "status",
                            "evidence_state",
                            "exposure",
                            "limitations",
                            "scope",
                            "routing",
                            "sufficiency",
                        )
                    }
                )
            )
            record = payload.get("vulnerability")
            return (
                record
                if isinstance(record, dict) and record.get("id") == identifier
                else None
            )

        if single_cve:
            record = lookup(identifiers[0])
            if record:
                records.append(record)
        else:
            # All non-single-CVE queries retain verbatim normalized forwarding.
            # Native multi-identifier comparison/abstention is authoritative.
            query_payload = self.query(q, top_k=cap)
            vulnerability = query_payload.get("vulnerability") or {}
            if identifiers:
                if (
                    query_payload.get("routing", {}).get("effective_mode")
                    == "multi_identifier"
                ):
                    values = [
                        vulnerability,
                        *vulnerability.get("related_vulnerabilities", []),
                    ]
                    allowed = {x for x in identifiers if x.startswith("CVE-")}
                    for value in values:
                        if value.get("id") in allowed and value["id"] not in {
                            r["id"] for r in records
                        }:
                            record = lookup(value["id"])
                            if record:
                                records.append(record)
                    notes.append(
                        "Multiple identifiers use the native comparison and per-identifier qualification. The legacy row cap can limit projected records; no first-identifier substitution or complete comparison is inferred."
                    )
                else:
                    notes.append(
                        "Native identifier ambiguity, absence or non-CVE evidence is preserved; generic product CVEs are not substituted."
                    )
            else:
                discovered = [
                    c.get("cve_id")
                    for c in vulnerability.get("discovery", {}).get("candidates", [])
                    if isinstance(c, dict) and c.get("cve_id")
                ]
                if discovered:
                    ids = list(dict.fromkeys(discovered))
                elif inventory:
                    product = self.product_evidence(
                        technology, **({"version": version} if version else {})
                    )
                    ids = list(
                        dict.fromkeys(
                            m["cve_id"]
                            for m in product.get("matches", [])
                            if m.get("cve_id")
                        )
                    )
                else:
                    ids = []
                    notes.append(
                        "Question-specific knowledge route: no native CVE discovery evidence connects a CVE to this weakness question. Generic product inventory is not a relevance substitute; valid knowledge passages remain below."
                    )
                for identifier in ids[:cap]:
                    record = lookup(identifier)
                    if record:
                        records.append(record)
        rows = []
        provenance = []
        for record in records[:cap]:
            identifier = record["id"]
            if str(record.get("status", "")).upper() in {"REJECTED", "WITHDRAWN"}:
                notes.append(
                    "Record is not active vulnerability evidence: "
                    + _dump(
                        {
                            "cve_id": identifier,
                            "status": record.get("status"),
                            "assertions": [
                                {
                                    k: a.get(k)
                                    for k in (
                                        "id",
                                        "source_id",
                                        "revision",
                                        "snapshot_id",
                                        "raw_record_hash",
                                        "snapshot_hash",
                                    )
                                }
                                for a in record.get("assertions", [])
                            ],
                        }
                    )
                )
                continue
            # The actual team planner uses the requested ID as its technology
            # placeholder. This is an informational record lookup, not an
            # observation of the record's affected product or target exposure.
            unknown_technology = technology.casefold() in {
                identifier.casefold(),
                "unknown",
                "unspecified",
            }
            if single_cve and unknown_technology:
                vm = "unverified" if version else None
                row, detail = _project_record(record, technology, [], vm)
                row["affected_product"] = ""
                row["affected_versions"] = ""
                detail["projection_notes"].append(
                    "Observed technology is unknown or the planner ID placeholder; product/version applicability and target exposure are unknown. No observed product or version is inferred from record facts."
                )
                notes.append(
                    "Informational explicit-ID lookup with unknown observed technology; no product or applicability claim. Target exposure remains unknown."
                )
                rows.append(row)
                provenance.append(detail)
                continue
            # A broad candidate cap/ambiguity is not the completeness of this
            # selected CVE. Ask the existing scoped native function separately.
            scoped[identifier] = self.product_evidence(
                technology,
                cve_id=identifier,
                **({"version": version} if version else {}),
            )
            selected = [
                m
                for m in scoped[identifier].get("matches", [])
                if m.get("cve_id") == identifier
            ]
            vm, ambiguous = _qualify(
                scoped[identifier], selected, lookup_states.get(identifier)
            )
            notes.append(
                "Native scoped product qualification for "
                + identifier
                + ": "
                + _dump(
                    {
                        "cve_filter": scoped[identifier].get("cve_filter"),
                        "match_count": len(selected),
                        "candidate_limit_reached": scoped[identifier].get(
                            "candidate_limit_reached"
                        ),
                        "identity_ambiguous": ambiguous,
                        "source_applicability": vm if version else None,
                        "exposure": "unknown",
                        "limitations": scoped[identifier].get("limitations", []),
                    }
                )
            )
            if not selected:
                notes.append(
                    identifier
                    + " exists as a native record but has no selected local evidence for the supplied technology; no matching CVE row is projected and absence is not an unaffected verdict."
                )
                continue
            if not version:
                vm = None
            # Explicit ID requests retain recorded non-applicability information;
            # inventory/discovery does not label known-unaffected rows as findings.
            if vm is False and not identifiers:
                continue
            row, detail = _scoped_projection(record, technology, selected, vm)
            rows.append(row)
            provenance.append(detail)
        evidence = query_payload.get("evidence", [])[:cap]
        for ev in evidence:
            if not self.resolve_citation(ev).get("valid"):
                raise RuntimeUnavailable(
                    "Native citation validation failed; no unverified citation is returned"
                )
        notes.append(
            "Adapter route and relevance scope: "
            + _dump(
                {
                    "route": route,
                    "identifiers": identifiers,
                    "generic_product_inventory": inventory,
                    "observed_technology": technology,
                    "observed_version": version or None,
                    "target_exposure": "unknown",
                }
            )
        )
        if query_payload:
            notes.append(
                "Native query qualification: "
                + _dump(
                    {
                        k: query_payload.get(k)
                        for k in (
                            "status",
                            "evidence_state",
                            "exposure",
                            "limitations",
                            "routing",
                            "sufficiency",
                            "scope",
                        )
                    }
                )
            )
        if product:
            notes.append(
                "Native product inventory discovery qualification: "
                + _dump(
                    {
                        k: product.get(k)
                        for k in (
                            "candidate_limit",
                            "candidate_limit_reached",
                            "status_counts",
                            "exposure",
                            "limitations",
                        )
                    }
                )
            )
        if evidence:
            notes.append(
                "Native knowledge evidence (human-readable only under this legacy contract): "
                + _dump(evidence)
            )
        if provenance:
            notes.append(
                "CVE source provenance and projection limitations: " + _dump(provenance)
            )
        if args["dynamic_context"]:
            notes.append(
                "dynamic_context retained in metadata. Native defaults offer no compatible rank-only booster parameter; it is not applied as a filter or ranking override."
            )
        if args["include_exploits"]:
            notes.append(
                "No compatible structured exploit-row channel is provided by this native runtime; exploits=[] rather than synthesized PoCs. Original native knowledge/graph/source capabilities remain available internally."
            )
        notes.append(
            "Caller-supplied technology/version and observed symptoms are not CVE confirmation. Rows are source-grounded candidates or explicit identifier records; source applicability, missing prerequisites and target-specific verification remain distinct. Target exposure is unknown."
        )
        notes = list(dict.fromkeys(notes))
        self._local.phase2_notes = notes
        return {
            "vulnerabilities": rows,
            "evidence": evidence,
            "provenance": provenance,
            "notes": notes,
            "native_calls": list(self._local.calls),
            "product_evidence": {"inventory": product, "per_cve": scoped},
            "query_response": query_payload,
        }


_engines = {}
_lock = threading.Lock()


def get_engine(config_path=None):
    settings = RuntimeSettings.from_file(config_path)
    with _lock:
        if settings not in _engines:
            _engines[settings] = RagEngine(settings)
        return _engines[settings]


def close_engines():
    with _lock:
        engines = list(_engines.values())
        _engines.clear()
    for engine in engines:
        engine.close()


atexit.register(close_engines)


def execute_tool_call(tool_call, db_path=None, *, engine=None):
    try:
        call = validate_tool_call(tool_call)
    except ToolCallValidationError:
        return _original.execute_tool_call(tool_call, db_path, engine=engine)
    try:
        engine = engine or get_engine()
    except Exception as exc:
        args = call["arguments"]
        signature = f"{TOOL_NAME}(technology={args['technology']!r}, version={args['version']!r})"
        return {
            "tool": TOOL_NAME,
            "status": "error",
            "error": "native RAG unavailable: " + str(exc),
            "result": {},
            "meta": {"request_signature": signature},
        }
    output = _original.execute_tool_call(tool_call, db_path, engine=engine)
    if output.get("status") != "error" and hasattr(engine._local, "phase2_route"):
        intent = engine._local.phase2_route
        mode = (
            ("exact" if intent["version_supplied"] else "cve_lookup")
            if intent["single_cve"]
            else "broad"
        )
        output["meta"]["search_mode"] = mode
        prefix = (
            "Single explicit CVE route; a supplied version is source-qualified, not proof of target exposure."
            if intent["single_cve"]
            else "Broad native question, comparison or product-inventory route; version presence alone does not establish an exact identifier route."
        )
        output["meta"]["meta_message"] = (
            prefix + " " + " ".join(engine._local.phase2_notes)
        )
    return output
