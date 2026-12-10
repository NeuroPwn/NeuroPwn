from __future__ import annotations

import json
import os
import platform
import statistics
import time
from pathlib import Path
from typing import Any

import numpy as np

from .common import ROOT, atomic_json, digest, disk_bytes, implementation_digest, utcnow
from .doctor import doctor
from .retrieval.index import Index
from .retrieval.query import Retriever
from .storage.database import connect

def peak_rss() -> int | None:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [(name, ctypes.c_size_t) for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        counter = Counters()
        counter.cb = ctypes.sizeof(counter)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counter), counter.cb):
            return int(counter.PeakWorkingSetSize)
        return None
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(value if platform.system() == "Darwin" else value * 1024)
    except ImportError:
        return None

def latency(values: list[float]) -> dict[str, float]:
    return {"samples":len(values), "p50_ms":float(np.percentile(values,50)), "p95_ms":float(np.percentile(values,95))}

def validate_official_labels(labels: dict[str, Any], retriever: Retriever) -> None:
    snapshots = retriever.index.manifest["snapshots"]
    if labels.get("kind") != "official-heldout" or retriever.index.encoder.metadata.get("fixture") or retriever.index.manifest["backend"] != "faiss":
        raise ValueError("Production evaluation requires official labels, real model and FAISS")
    if any(s["kind"] != "official" for s in snapshots) or not snapshots:
        raise ValueError("Production evaluation cannot include synthetic snapshots")
    if set(labels.get("snapshot_ids", [])) != {s["id"] for s in snapshots}:
        raise ValueError("Held-out labels do not match the exact indexed source snapshots")
    questions = labels.get("questions", [])
    required = {"definitions", "remediation", "standards", "exact", "unknown", "ambiguous"}
    if len(questions) < 30 or not required.issubset({q.get("category") for q in questions}):
        raise ValueError("Need at least 30 questions across all acceptance categories")
    if len({q.get("id") for q in questions}) != len(questions):
        raise ValueError("Held-out question IDs must be unique")
    with connect(retriever.index.stores.knowledge_db, True) as db:
        documents = {row[0] for row in db.execute("SELECT DISTINCT document_id FROM chunks")}
        for question in questions:
            if not question.get("query"):
                raise ValueError("Every held-out question needs query text")
            expected = question.get("expected_documents", [])
            if not set(expected).issubset(documents):
                raise ValueError("Held-out expected document is not in the indexed snapshot")
            if question["category"] in ("definitions", "remediation", "standards") and not expected:
                raise ValueError("Source-grounded retrieval questions require expected document IDs")
            if question["category"] == "exact" and not (question.get("expected_id") or expected):
                raise ValueError("Exact questions require an identity or expected documents")

def evaluate(root: Path, retriever: Retriever, report_path: Path | None = None, labels_path: Path | None = None) -> dict[str, Any]:
    fixture = bool(retriever.index.encoder.metadata.get("fixture"))
    if not fixture and labels_path is None:
        raise ValueError("A separate official-source held-out set must be frozen before production evaluation; synthetic labels cannot validate production")
    labels_path = labels_path or ROOT / "tests/fixtures/heldout.json"
    if labels_path.stat().st_size > 1048576:
        raise ValueError("Evaluation labels exceed 1 MiB")
    labels = json.loads(labels_path.read_text(encoding="utf-8"))
    if fixture and labels.get("kind") != "synthetic-fixture":
        raise ValueError("Official labels cannot be evaluated with fixture embeddings")
    if not fixture:
        validate_official_labels(labels, retriever)
    questions = labels["questions"]
    code_revision = implementation_digest(ROOT)
    sources_path = ROOT / "sources.yaml" if (ROOT / "sources.yaml").exists() else ROOT / "memory/rag/sources.yaml"
    report: dict[str, Any] = {"kind":"synthetic-fixture", "production_acceptance":False, "at":utcnow(), "sample_size":len(questions), "labels_sha256":digest(labels_path.read_bytes()), "implementation_sha256":code_revision, "registry_sha256":digest(sources_path.read_bytes()), "git_commit":None, "code_revision_note":"Uncommitted dedicated workspace; implementation SHA uses canonical sorted-JSON source digest", "encoder":retriever.index.encoder.metadata, "backend":retriever.index.manifest["backend"], "snapshot_revisions":retriever.index.manifest["snapshots"], "methodology":labels["methodology"], "environment":doctor(root), "baselines":{}, "limitations":["Hash vector baseline is lexical and not a learned semantic model.", "No official-source retrieval quality or real BGE/FAISS performance measured.", "Cold measurements reopen and revalidate index files in-process with OS cache retained; they are not a cold OS cache or fresh Python process.", "Warm measurements reuse the loaded index; query SQLite connections are reopened read-only each call.", "Unsupported assertion checks are output-contract/citation checks, not a semantic fact-checker."]}
    if not fixture:
        report["kind"] = "official-heldout"
        report["limitations"] = report["limitations"][2:]
    for mode in ("fts","semantic","hybrid"):
        recalls, reciprocal, timings, cold, filtered_recalls = [], [], [], [], []
        identities, no_answer, ambiguous, resolutions = [], [], [], []
        unsupported = 0
        details = []
        for question in questions:
            started = time.perf_counter()
            reopened = Retriever(Index.active(root,retriever.index.encoder))
            filters = {"source_ids":question.get("sources"), "types":question.get("types")}
            reopened.query(question["query"], mode=mode, **filters)
            cold.append((time.perf_counter()-started)*1000)
            for repeat in range(3):
                started = time.perf_counter()
                response = retriever.query(question["query"], mode=mode, top_k=10, **filters)
                timings.append((time.perf_counter()-started)*1000)
            ranked_documents = [e.source_url.rsplit("/",1)[-1] if fixture else e.document_id for e in response.evidence]
            retrieved = list(dict.fromkeys(ranked_documents))
            expected = question.get("expected", []) if fixture else question.get("expected_documents", [])
            if expected:
                recalls.append(len(set(expected) & set(ranked_documents[:5])) / len(set(expected)))
                if question.get('sources') or question.get('types'):
                    filtered_recalls.append(recalls[-1])
                reciprocal.append(next((1/(i+1) for i,item in enumerate(ranked_documents[:10]) if item in expected),0.0))
            if "expected_id" in question:
                identities.append(bool(response.vulnerability and response.vulnerability["id"] == question["expected_id"] and ("expected_status" not in question or response.vulnerability["status"] == question["expected_status"])))
            if question["category"] == "unknown":
                no_answer.append(response.status == "no_evidence" and not response.evidence and not response.vulnerability)
            if question["category"] == "ambiguous":
                ambiguous.append(response.exposure == "unknown")
            unsupported += int(response.exposure != "unknown")
            for evidence in response.evidence:
                valid = retriever.resolve(evidence)
                resolutions.append(valid)
                unsupported += int(not valid)
            if response.vulnerability:
                with connect(retriever.index.stores.structured_db,True) as db:
                    for assertion in response.vulnerability["assertions"]:
                        unsupported += int(not db.execute("SELECT 1 FROM cve_assertions WHERE id=? AND snapshot_id=? AND raw_record_hash=?", (assertion["id"],assertion["snapshot_id"],assertion["raw_record_hash"])).fetchone())
            details.append({"question_id":question["id"], "status":response.status, "retrieved":retrieved, "expected":expected})
        baseline = {"label":("hash-vector-fixture" if mode == "semantic" else mode+"-fixture") if fixture else mode+"-official", "answerable_retrieval_questions":len(recalls), "recall_at_5":statistics.mean(recalls) if recalls else 0.0, "mrr_at_10":statistics.mean(reciprocal) if reciprocal else 0.0, "exact_identity_validity":sum(identities)/len(identities) if identities else 0.0, "exact_cases":len(identities), "citation_resolution":sum(resolutions)/len(resolutions) if resolutions else 0.0, "citations_checked":len(resolutions), "unsupported_assertion_count":unsupported, "no_answer_passed":sum(no_answer), "no_answer_cases":len(no_answer), "ambiguous_unknown_passed":sum(ambiguous), "ambiguous_cases":len(ambiguous), "warm_latency":latency(timings), "reopen_latency":latency(cold), "details":details}
        baseline["goal_passed"] = bool(baseline["recall_at_5"] >= .85 and baseline["exact_identity_validity"] == 1 and baseline["citation_resolution"] == 1 and unsupported == 0 and all(no_answer) and all(ambiguous))
        baseline['filtered_questions'] = len(filtered_recalls)
        baseline['filtered_recall_at_5'] = statistics.mean(filtered_recalls) if filtered_recalls else None
        report["baselines"][mode] = baseline
    report["footprint"] = {"store_bytes":disk_bytes(root / "data"), "model_bytes":disk_bytes(ROOT / "models"), "process_peak_rss_bytes":peak_rss()}
    report["fixture_gate_passed"] = bool(fixture and report["baselines"]["hybrid"]["goal_passed"])
    report["production_acceptance"] = bool(not fixture and report["baselines"]["hybrid"]["goal_passed"] and all(report["baselines"]["hybrid"][k] > 0 for k in ("no_answer_cases", "ambiguous_cases", "exact_cases")))
    atomic_json(report_path or ROOT / ("reports/M6-evaluation.json" if fixture else "reports/official-evaluation.json"),report)
    return report
