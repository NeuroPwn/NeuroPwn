"""Resumable isolated knowledge construction using the existing V2 architecture.

No activation, network acquisition, test execution, or structured-store copying.
The SQLite plan and embedding progress are construction workspaces, not a new
runtime storage architecture. Every source view is imported transactionally.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import uuid
import time
from typing import Any

import numpy as np

from ..common import atomic_json, digest, disk_bytes, file_digest, implementation_digest, utcnow
from ..graph import build_document_graph, verify_graph_integrity
from ..normalize.text import chunk, clean, markdown
from ..retrieval.embedding import BGEEncoder
from ..storage.database import connect, import_snapshot
from ..storage.descriptor import (
    StagingBudgetTracker, read_generation_pointer, validate_v2_descriptor,
    _build_descriptor_for_staged_dir,
    validate_generation_name,
)
from ..storage.ownership import serialized_writer, require_expected_parent
from ..storage.payload import validate_index_payload
from .prepared import iter_jsonl, normalize_record
from .registry import Registry

CAP = 256 * 1024 * 1024


def _require_owned_candidate(root: Path, knowledge: Path) -> None:
    directory = knowledge.resolve().parent
    name = validate_generation_name(directory.name)
    expected = (root/'data/indexes/.staging'/('corpus-'+name)/name/'knowledge.sqlite').resolve()
    if knowledge.resolve() != expected or not expected.is_relative_to((root/'data/indexes/.staging').resolve()):
        raise ValueError('Mutation target is not this producer\'s isolated candidate')


def _checkpoint_json(path: Path, value: Any) -> None:
    # Windows readers/antivirus may temporarily deny replacing a report file.
    # Retry the owned checkpoint publication, never the completed model batches.
    for attempt in range(50):
        try:
            atomic_json(path, value)
            return
        except PermissionError:
            if attempt == 49:
                raise
            time.sleep(0.05)


def _merge_duplicate_provenance(root: Path, dataset: Path, plan_path: Path, knowledge: Path, tracker: StagingBudgetTracker) -> None:
    """Keep every deduplicated record's attribution and upstream identity."""
    _require_owned_candidate(root, knowledge)
    registry = Registry(root/'sources.yaml' if (root/'sources.yaml').exists() else None)
    with sqlite3.connect(plan_path) as plan:
        if plan.execute("SELECT 1 FROM completed WHERE file='duplicate_provenance'").fetchone():
            return
        wanted = {r[0]:r[1] for r in plan.execute("SELECT origin,details FROM decisions WHERE reason='exact_duplicate' AND origin NOT LIKE 'baseline:%'")}
        by_file: dict[str, dict[int,str]] = {}
        for origin,key in wanted.items():
            name,number=origin.rsplit(':',1)
            by_file.setdefault(name,{})[int(number)]=key
        tracker.check(16*1024*1024,phase='duplicate_provenance_transaction')
        with connect(knowledge) as db:
            for name,numbers in by_file.items():
                with (dataset/'normalized'/name).open(encoding='utf-8') as stream:
                    for number,line in enumerate(stream,1):
                        if number not in numbers:
                            continue
                        key=numbers[number]
                        stored=plan.execute('SELECT payload FROM docs WHERE id=?',(key,)).fetchone()
                        if stored is None:
                            raise ValueError('Missing canonical duplicate target')
                        doc=json.loads(stored[0]); incoming=json.loads(line)
                        provenance=doc.setdefault('provenance',{})
                        alternate={k:v for k,v in incoming.items() if k not in {'text','token_count_estimate','estimated_chunks','oversized_for_single_doc'}}
                        alternate['frozen_input_origin']=f'{name}:{number}'
                        copies=provenance.setdefault('deduplicated_records',[])
                        if alternate not in copies:
                            copies.append(alternate)
                        payload=_json(doc)
                        plan.execute('UPDATE docs SET payload=?,bytes=? WHERE id=?',(payload,len(payload.encode()),key))
                        for row in db.execute('SELECT d.id,d.relations_json FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.source_id=? AND d.source_url=? AND d.section=? AND d.text_hash=?',(doc['source_id'],doc['source_url'],doc['section'],digest(doc['text']))).fetchall():
                            metadata=json.loads(row['relations_json'] or '{}'); metadata['provenance']=provenance
                            db.execute('UPDATE documents SET relations_json=? WHERE id=?',(_json(metadata),row['id']))
        plan.execute("INSERT INTO completed VALUES('duplicate_provenance')")
        plan.commit()


def _fit_final_payload(root: Path, plan_path: Path, knowledge: Path, tracker: StagingBudgetTracker) -> None:
    """Use actual persisted bytes, exact mapping serialization and whole sources.

    Prune only this unpublished candidate's optional source views. The frozen
    dataset, retained plan, active generation and historical assets remain intact.
    Deleted candidate pages remain counted: no unbudgeted VACUUM copy is made.
    """
    _require_owned_candidate(root, knowledge)
    inventory_path=root/'reports/final-sprint/corpus-inventory.json'
    inventory=json.loads(inventory_path.read_text(encoding='utf-8'))
    with sqlite3.connect(plan_path) as plan:
        mandatory={r[0] for r in plan.execute("SELECT DISTINCT source_id FROM docs WHERE origin LIKE 'baseline:%'")}
        with connect(knowledge) as db:
            while True:
                mapping=[{'chunk_id':r[0],'text_hash':r[1]} for r in db.execute('SELECT id,text_hash FROM chunks ORDER BY id')]
                # Descriptor stores the mapping once, pretty-printed. Reserve a
                # further 1 MiB for source/store/graph/model metadata and headers.
                manifest_reserve=len(json.dumps({'mapping':mapping},indent=2).encode())+1048576
                projected=knowledge.stat().st_size+len(mapping)*384*8+manifest_reserve+256
                if projected<=CAP:
                    break
                optional=[r for r in inventory['sources'] if r['included'] and r['source_id'] not in mandatory]
                if not optional:
                    raise ValueError(f'Mandatory baseline exceeds knowledge capacity: {projected-CAP} bytes short')
                # Prefer removing redundant broad guidance while retaining the
                # specific books, systems, identity, protocol and case sources.
                redundant={'cncf_security_whitepaper':0,'owasp_devguide':1,'owasp_top10':2,'owasp_codereview':3}
                drop=min(optional,key=lambda r:(redundant.get(r['source_id'],10),-r['chunks']))
                sid=drop['source_id']
                tracker.check(16*1024*1024,phase=f'capacity_select_defer_{sid}')
                ids=[r[0] for r in db.execute('SELECT id FROM snapshots WHERE source_id=?',(sid,))]
                for snapshot in ids:
                    db.execute('DELETE FROM graph_edges WHERE snapshot_id=?',(snapshot,))
                    db.execute('DELETE FROM chunk_fts WHERE chunk_id IN (SELECT c.id FROM chunks c JOIN documents d ON d.id=c.document_id WHERE d.snapshot_id=?)',(snapshot,))
                    db.execute('DELETE FROM chunks WHERE document_id IN (SELECT id FROM documents WHERE snapshot_id=?)',(snapshot,))
                    db.execute('DELETE FROM documents WHERE snapshot_id=?',(snapshot,))
                    db.execute('DELETE FROM exclusions WHERE snapshot_id=?',(snapshot,))
                    db.execute('DELETE FROM snapshots WHERE id=?',(snapshot,))
                db.execute('DELETE FROM sync_state WHERE source_id=?',(sid,))
                db.execute('DELETE FROM sources WHERE id=?',(sid,))
                db.commit()
                plan.execute('UPDATE docs SET selected=0 WHERE source_id=?',(sid,)); plan.commit()
                drop.update(included=False,reason='actual final database + vector pair + serialized manifest exceeds 256 MiB; whole optional source deferred',candidate_pages_reclaimed=False)
                atomic_json(inventory_path,inventory)
                print(f'Capacity deferred {sid}; {drop["chunks"]} chunks retained in frozen plan',flush=True)
            inventory['final_capacity_projection']={'knowledge_db_bytes':knowledge.stat().st_size,'chunks':len(mapping),'manifest_reserve_bytes':manifest_reserve,'total_projected_bytes':projected,'limit_bytes':CAP}
            atomic_json(inventory_path,inventory)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _identity(doc: dict[str, Any]) -> str:
    url = re.sub(r"(/(?:blob|raw)/)[0-9a-f]{40}/", r"\1REV/", doc["source_url"].split("#")[0])
    return digest(_json([doc["source_id"], url, doc["section"], doc.get("document_version")]))


def segment_document(doc: dict[str, Any], encoder: Any) -> list[dict[str, Any]]:
    """Losslessly split oversized sections at original character boundaries.

    Token slices are used by chunk(); source segments retain original characters
    and explicit parent hash, offsets and section path for complete provenance.
    """
    text = doc["text"]
    allowance = min(360, encoder.max_tokens - len(encoder.tokens(doc["title"])) - 4)
    if allowance <= 50:
        raise ValueError("Title leaves insufficient model token budget")
    budget = (allowance - 50) * 200
    if len(encoder.tokens(text)) <= budget:
        return [doc]
    pieces = []
    start = 0
    while start < len(text):
        lo, hi = start + 1, min(len(text), start + budget * 5)
        best = start
        while lo <= hi:
            mid = (lo + hi) // 2
            if len(encoder.tokens(text[start:mid])) <= budget:
                best = mid; lo = mid + 1
            else:
                hi = mid - 1
        if best == start:
            raise ValueError("Unable to segment source losslessly")
        boundary = text.rfind("\n", start + (best - start) // 2, best)
        if boundary > start:
            best = boundary + 1
        item = dict(doc)
        item["text"] = text[start:best]
        item["section"] = f"{doc['section']} [segment {len(pieces)+1}]"
        item["section_path"] = f"{doc.get('section_path',doc['section'])} > segment {len(pieces)+1}"
        item["provenance"] = {**doc.get("provenance", {}), "parent_text_hash": digest(text), "character_start": start, "character_end": best}
        pieces.append(item)
        start = best
    if "".join(p["text"] for p in pieces) != text:
        raise ValueError("Source segmentation lost text")
    return pieces


def _baseline_documents(root: Path, knowledge: Path) -> list[dict[str, Any]]:
    impact = json.loads((root / "reports/phase11/normalization-impact.json").read_text(encoding="utf-8"))
    corrections = {r["existing_document_id"]: r for r in impact["projected_document_and_chunk_changes"]}
    corrected = []
    result = []
    with connect(knowledge, True) as db:
        for row in db.execute("SELECT d.*,s.source_id,s.revision FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready' ORDER BY d.id"):
            doc = dict(row)
            relations = json.loads(doc["relations_json"] or "{}")
            body, reasons = clean(doc["body"])
            if doc["id"] in corrections:
                fix = corrections[doc["id"]]
                raw_path = root / fix["raw_path"]
                if file_digest(raw_path) != fix["raw_sha256"]:
                    raise ValueError("Pinned correction source changed")
                parsed = list(markdown(raw_path.read_bytes(), doc["source_url"].split("#")[0], document_version=doc["document_version"], doc_type=doc["type"]))
                matched = [d for d in parsed if d["section"] == doc["section"]]
                if len(matched) != 1:
                    raise ValueError("Correction section identity is ambiguous")
                body = matched[0]["text"]
                doc["title"] = fix["proposed_title"]
                corrected.append({"old_document_id": doc["id"], "old_model_inputs": fix["old_chunks"], "new_title": doc["title"], "new_body_sha256": digest(body)})
            provenance = {**relations.get("provenance", {}), "baseline_document_id": doc["id"], "immutable_source_revision": doc["revision"], "source_category": doc.get("vulnerability_category"), "normalization_exclusions": reasons, "untrusted_content": True}
            result.append({"source_id": doc["source_id"], "title": doc["title"], "section": doc["section"], "section_path": doc["section_path"] or doc["section"], "source_url": doc["source_url"], "text": body, "type": doc["type"], "external_id": doc["external_id"], "language": doc["language"], "license": doc["license"], "trust_tier": doc["trust_tier"], "document_version": doc["document_version"] or doc["revision"], "retrieved_at": doc["retrieved_at"], "vulnerability_category": doc["vulnerability_category"], "provenance": provenance, **{k:v for k,v in relations.items() if k != "provenance"}})
    if len(corrected) != 8:
        raise ValueError("All eight required baseline corrections must be present")
    atomic_json(root / "reports/final-sprint/eight-input-corrections.json", {"implemented": corrected, "tested": False})
    return result


def _plan_insert(plan: sqlite3.Connection, doc: dict[str, Any], encoder: Any, origin: str) -> None:
    for item in segment_document(doc, encoder):
        key = digest(_json([item["source_id"], item["source_url"], item["section"], digest(item["text"])]))
        prior = plan.execute("SELECT origin FROM docs WHERE id=?", (key,)).fetchone()
        if prior:
            if prior[0] != origin:
                plan.execute("INSERT OR IGNORE INTO decisions VALUES(?,?,?)", (origin, "exact_duplicate", key))
            continue
        chunks = list(chunk(item["text"], item["title"], encoder))
        if not chunks:
            plan.execute("INSERT OR IGNORE INTO decisions VALUES(?,?,?)", (origin, "empty_after_normalization", key)); continue
        payload = _json(item)
        near_hash = digest(" ".join(item["text"].casefold().split()))
        plan.execute("INSERT INTO docs VALUES(?,?,?,?,?,?,?,0)", (key, item["source_id"], payload, origin, len(chunks), len(payload.encode()), near_hash))
        for ordinal, (excerpt, tokens) in enumerate(chunks):
            plan.execute("INSERT INTO pieces VALUES(?,?,?,?,?,?)", (key, ordinal, excerpt, tokens, digest(excerpt), digest(item["title"] + "\n" + excerpt)))


def _fill_plan(root: Path, dataset: Path, plan_path: Path, knowledge: Path, encoder: Any, tracker: StagingBudgetTracker) -> None:
    registry = Registry(root / "sources.yaml")
    verified = json.loads((root / "reports/final-sprint/frozen-inputs-verified.json").read_text(encoding="utf-8"))
    with sqlite3.connect(plan_path) as plan:
        plan.execute("PRAGMA temp_store=MEMORY")
        plan.executescript("CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY,source_id TEXT,payload TEXT,origin TEXT,nchunks INTEGER,bytes INTEGER,near_hash TEXT,selected INTEGER); CREATE TABLE IF NOT EXISTS pieces(doc_id TEXT,ordinal INTEGER,text TEXT,tokens INTEGER,text_hash TEXT,input_key TEXT,PRIMARY KEY(doc_id,ordinal)); CREATE TABLE IF NOT EXISTS completed(file TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS decisions(origin TEXT,reason TEXT,details TEXT,PRIMARY KEY(origin,reason,details)); CREATE INDEX IF NOT EXISTS pieces_doc ON pieces(doc_id);")
        if not plan.execute("SELECT 1 FROM completed WHERE file='baseline'").fetchone():
            for doc in _baseline_documents(root, knowledge):
                _plan_insert(plan, doc, encoder, "baseline:" + doc["provenance"]["baseline_document_id"])
            plan.execute("INSERT INTO completed VALUES('baseline')")
            plan.commit()
            print("Baseline planned", flush=True)
        for file in verified["files"]:
            name = file["file"]
            if plan.execute("SELECT 1 FROM completed WHERE file=?", (name,)).fetchone():
                continue
            path = dataset / "normalized" / name
            if path.stat().st_size != file["bytes"]:
                raise ValueError("Frozen input size changed since one-time checksum verification")
            for number, row in iter_jsonl(path, registry):
                origin = f"{name}:{number}"
                if row["quarantined"] or row["lifecycle_status"] in {"revoked", "withdrawn", "superseded"}:
                    reason = "quarantined" if row["quarantined"] else row["lifecycle_status"]
                    plan.execute("INSERT OR IGNORE INTO decisions VALUES(?,?,?)", (origin, reason, row["doc_id"]))
                    continue
                doc = normalize_record(row, registry)
                if "excluded" in doc:
                    plan.execute("INSERT OR IGNORE INTO decisions VALUES(?,?,?)", (origin, "safety_exclusion", doc["excluded"])); continue
                _plan_insert(plan, doc, encoder, origin)
                if number % 250 == 0:
                    tracker.check(8 * 1024 * 1024, phase="tokenizer_plan")
                    if disk_bytes(plan_path.parent) - disk_bytes(plan_path.parent / 'candidate') > CAP:
                        raise ValueError("Construction workspace exceeds 256 MiB")
                    plan.commit()
                    print(f"Planned {name}:{number}", flush=True)
            plan.execute("INSERT INTO completed VALUES(?)", (name,))
            plan.commit()
            print(f"Completed tokenizer plan {name}", flush=True)


def _source_documents(plan: sqlite3.Connection, source_id: str) -> list[tuple[str, dict[str, Any]]]:
    return [(row[0], json.loads(row[1])) for row in plan.execute("SELECT id,payload FROM docs WHERE source_id=? AND selected=1 ORDER BY id", (source_id,))]


def _assemble(root: Path, plan_path: Path, destination: Path, tracker: StagingBudgetTracker) -> dict[str, Any]:
    registry = Registry(root / "sources.yaml")
    with sqlite3.connect(plan_path) as plan:
        plan.execute("CREATE TABLE IF NOT EXISTS assembled_sources(source_id TEXT PRIMARY KEY)")
        groups = [dict(source_id=r[0], documents=r[1], chunks=r[2], payload_bytes=r[3]) for r in plan.execute("SELECT source_id,count(*),sum(nchunks),sum(bytes) FROM docs GROUP BY source_id")]
        # All existing source views are mandatory. New sources are ordered for
        # source diversity, with small coherent sources ahead of large bundles.
        baseline = {r[0] for r in plan.execute("SELECT DISTINCT source_id FROM docs WHERE origin LIKE 'baseline:%'")}
        groups.sort(key=lambda r: (r["source_id"] not in baseline, r["chunks"], r["source_id"]))
        inventory = []
        selected_chunks = 0
        for group in groups:
            sid = group["source_id"]
            if plan.execute("SELECT 1 FROM assembled_sources WHERE source_id=?", (sid,)).fetchone():
                selected_chunks += group["chunks"]
                inventory.append({**group, "included": True}); continue
            current_size = destination.stat().st_size if destination.exists() else 0
            # Conservative source reservation: duplicated body/chunk/FTS text,
            # provenance/graph/index rows, two float32 payloads and mapping JSON.
            source_estimate = group["payload_bytes"] * 3 + group["chunks"] * (384 * 8 + 1200) + group["documents"] * 2048
            final_reserve = current_size + selected_chunks * (384 * 8 + 240) + source_estimate + 8 * 1024 * 1024
            mandatory = sid in baseline
            if final_reserve > CAP and not mandatory:
                inventory.append({**group, "included": False, "reason": "whole-source conservative final-generation capacity reservation", "estimated_increment_bytes": source_estimate})
                continue
            tracker.check(max(source_estimate, 8 * 1024 * 1024), phase=f"before_source_{sid}")
            plan.execute("UPDATE docs SET selected=1 WHERE source_id=?", (sid,)); plan.commit()
            docs = _source_documents(plan, sid)
            source = registry.approved(sid, purpose="prepared")
            view_hash = digest(_json([(key, digest(_json(doc))) for key, doc in docs]))
            manifest = {"revision": "prepared-view:" + view_hash, "sha256": view_hash, "fetched_at": utcnow(), "path": "offline:frozen-prepared-jsonl-and-retained-baseline", "kind": "official"}
            imported = import_snapshot(destination, source, manifest, documents=(doc for _,doc in docs))
            snapshot = imported["snapshot_id"]
            with connect(destination) as db:
                for key, doc in docs:
                    doc_id = digest(snapshot + doc["source_url"] + doc["section"] + digest(doc["text"]))
                    db.execute("DELETE FROM chunk_fts WHERE chunk_id IN (SELECT id FROM chunks WHERE document_id=?)", (doc_id,))
                    for ordinal, text, tokens, text_hash in plan.execute("SELECT ordinal,text,tokens,text_hash FROM pieces WHERE doc_id=? ORDER BY ordinal", (key,)):
                        chunk_id = digest(doc_id + str(ordinal) + text_hash + _json(json.loads((root/'data/indexes'/json.loads((root/'data/indexes/active.json').read_text())["generation"]/'manifest.json').read_text())["encoder"]))
                        db.execute("INSERT OR IGNORE INTO chunks VALUES(?,?,?,?,?,?)", (chunk_id, doc_id, ordinal, text, tokens, text_hash))
                        db.execute("INSERT INTO chunk_fts VALUES(?,?,?)", (chunk_id, doc["title"], text))
            plan.execute("INSERT INTO assembled_sources VALUES(?)", (sid,)); plan.commit()
            selected_chunks += group["chunks"]
            tracker.check(0, phase=f"source_committed_{sid}", knowledge_only_bytes=destination.stat().st_size + selected_chunks*(384*8+240) + 8*1024*1024)
            inventory.append({**group, "included": True})
            print(f"Imported {sid}: {len(docs)} docs / {group['chunks']} chunks; DB {destination.stat().st_size}", flush=True)
        # Fill remaining measured capacity with complete document bundles from
        # deferred sources; no arbitrary chunk-count ceiling is applied.
        # Whole-source inclusion remains preferred to avoid fragmentary books.
        near = [dict(hash=r[0], copies=r[1]) for r in plan.execute("SELECT near_hash,count(*) FROM docs GROUP BY near_hash HAVING count(*)>1")]
        decisions = [dict(origin=r[0], reason=r[1], details=r[2]) for r in plan.execute("SELECT * FROM decisions ORDER BY origin")]
        return {"sources": inventory, "near_duplicates": near, "decisions": decisions, "planned_documents": plan.execute("SELECT count(*) FROM docs").fetchone()[0], "planned_chunks": plan.execute("SELECT count(*) FROM pieces").fetchone()[0]}


@serialized_writer
def construct(root: Path, dataset: Path) -> dict[str, Any]:
    """Build one isolated candidate, retaining a durable workspace on interruption."""
    report = root / "reports/final-sprint"
    state_path = report / "construction-state.json"
    parent, pointer, parent_manifest = read_generation_pointer(root)
    active_sha = file_digest(root / "data/indexes/active.json")
    state = json.loads(state_path.read_text()) if state_path.exists() else {"generation": "generation-" + uuid.uuid4().hex, "active_pointer_sha256": active_sha, "stage": "start"}
    if state["active_pointer_sha256"] != active_sha:
        raise ValueError("Active pointer changed since construction started")
    generation = validate_generation_name(state["generation"])
    work = root / "data/indexes/.staging" / ("corpus-" + generation)
    staged = work / generation
    final = root / "data/indexes" / generation
    if state['stage'] == 'implementation_candidate_constructed':
        result = state['result']
        if file_digest(final/'manifest.json') != result['manifest_sha256']:
            raise ValueError('Completed candidate manifest changed')
        for name,asset in result['assets'].items():
            if Path(name).name != name or file_digest(final/name) != asset['sha256']:
                raise ValueError('Completed candidate payload changed')
        return result
    work.mkdir(parents=True, exist_ok=True)
    tracker = StagingBudgetTracker(root, work)
    if final.is_dir():
        # Recover a crash after directory promotion but before receipt publication.
        # Adopt only the exact preserved payload; never rewrite its descriptor.
        if state['stage'] != 'indexed':
            raise ValueError('Unexpected existing final candidate; preserve it for recovery')
        tracker.track(final)
        tracker.check(0, phase='resume_promoted_candidate_reservation', knowledge_only_bytes=disk_bytes(final))
        promoted_manifest=json.loads((final/'manifest.json').read_text())
        if promoted_manifest.get('parent_generation') != parent.name or promoted_manifest.get('producer_implementation_sha256') != implementation_digest():
            raise ValueError('Promoted candidate parent/runtime identity changed')
        from types import SimpleNamespace
        promoted_stores=validate_v2_descriptor(final,promoted_manifest,SimpleNamespace(metadata=promoted_manifest['encoder'],dimensions=384),store_root=root)
        matrix,_,_=validate_index_payload(promoted_stores,promoted_manifest)
        matrix._mmap.close()
        with connect(final/'knowledge.sqlite',True) as db:
            documents=db.execute('SELECT count(*) FROM documents').fetchone()[0]
        result={'generation':generation,'manifest_sha256':file_digest(final/'manifest.json'),'parent_generation':parent.name,'runtime_fingerprint':implementation_digest(),'documents':documents,'chunks':promoted_manifest['count'],'assets':{p.name:{'bytes':p.stat().st_size,'sha256':file_digest(p)} for p in final.iterdir() if p.is_file()},'reused_vectors':state['reused_vectors'],'reembedded_vectors':state['reembedded_vectors'],'activated':False,'tests_executed':False,'final_testing':'requires explicit owner authorization','production_acceptance':False,'independent_human_acceptance':False,'active_pointer_sha256':active_sha,'capacity':tracker.summary()}
        _checkpoint_json(report/'candidate-result.json',result)
        state.update(stage='implementation_candidate_constructed',at=utcnow(),result=result)
        _checkpoint_json(state_path,state)
        return result
    staged.mkdir(exist_ok=True)
    # The first check reserves the unconsumed portion of the full 512 MiB
    # envelope. Retained files already count in measured usage on a resume.
    tracker.check(0, phase='initial_construction_reservation' if state['stage']=='start' else 'resume_remaining_construction_reservation')
    def checkpoint(stage: str, **extra: Any) -> None:
        state.update(stage=stage, at=utcnow(), **extra)
        _checkpoint_json(state_path, state)
        _checkpoint_json(report / "construction-capacity.json", tracker.summary())
    checkpoint(state["stage"])
    encoder = BGEEncoder(root / "models/bge-small-en-v1.5")
    if encoder.metadata != parent_manifest["encoder"]:
        raise ValueError("Pinned production model identity changed")
    stores = validate_v2_descriptor(parent, parent_manifest, encoder, store_root=root)
    plan_path = work / "plan.sqlite"
    if state["stage"] in {"start", "planning"}:
        checkpoint("planning")
        _fill_plan(root, dataset, plan_path, stores.knowledge_db, encoder, tracker)
        checkpoint("planned")
    know = staged / "knowledge.sqlite"
    if state["stage"] in {"planned", "assembling"}:
        checkpoint("assembling")
        inventory = _assemble(root, plan_path, know, tracker)
        atomic_json(report / "corpus-inventory.json", inventory)
        with connect(know) as db:
            graph = build_document_graph(db, preserve_created_from=stores.knowledge_db, resource_check=lambda n: tracker.check(n, phase="document_graph"))
            graph_integrity = verify_graph_integrity(db)
            if not graph_integrity.get("valid"):
                raise ValueError("Constructed document graph inconsistent")
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Constructed SQLite artifact inconsistent")
        checkpoint("assembled", document_graph=graph)
    if state["stage"] == "assembled":
        _fit_final_payload(root, plan_path, know, tracker)
        _merge_duplicate_provenance(root, dataset, plan_path, know, tracker)
        _fit_final_payload(root, plan_path, know, tracker)
        with connect(know) as db:
            graph = build_document_graph(db, preserve_created_from=stores.knowledge_db, resource_check=lambda n: tracker.check(n, phase='selected_document_graph'))
            if not verify_graph_integrity(db).get('valid') or db.execute('PRAGMA foreign_key_check').fetchall():
                raise ValueError('Selected candidate graph inconsistent')
        checkpoint('assembled', document_graph=graph)
    with connect(know, True) as db:
        rows = [dict(r) for r in db.execute("SELECT c.id,c.text,c.text_hash,d.title FROM chunks c JOIN documents d ON d.id=c.document_id ORDER BY c.id")]
        document_count = db.execute("SELECT count(*) FROM documents").fetchone()[0]
    mapping = [{"chunk_id": r["id"], "text_hash": r["text_hash"]} for r in rows]
    plan_identity = digest(_json([encoder.metadata, [(r["id"],digest(r["title"]+'\n'+r["text"])) for r in rows]]))
    if state.get("embedding_plan") not in (None, plan_identity):
        raise ValueError("Embedding resume plan mismatch")
    vector_path = staged / "vectors.npy"
    completed = int(state.get("embedded_rows", 0))
    reuse = int(state.get("reused_vectors", 0))
    if state["stage"] in {"assembled", "embedding"}:
        descriptor_reserve = len(json.dumps({'mapping':mapping},indent=2).encode()) + 1048576
        tracker.check(len(rows)*384*8+descriptor_reserve, phase="vector_and_faiss_reservation", knowledge_only_bytes=know.stat().st_size+len(rows)*384*8+descriptor_reserve+256)
        vectors = np.lib.format.open_memmap(vector_path, mode="r+" if vector_path.exists() else "w+", dtype=np.float32, shape=(len(rows),384))
        old_vectors = np.load(stores.vectors_path, mmap_mode="r", allow_pickle=False)
        old_pos = {r["chunk_id"]:i for i,r in enumerate(parent_manifest["mapping"])}
        reusable = {}
        with connect(stores.knowledge_db, True) as db:
            for r in db.execute("SELECT c.id,c.text,d.title FROM chunks c JOIN documents d ON d.id=c.document_id"):
                if r["id"] in old_pos:
                    reusable[digest(r["title"]+'\n'+r["text"])] = old_pos[r["id"]]
        checkpoint("embedding", embedding_plan=plan_identity, embedded_rows=completed, reused_vectors=reuse)
        candidate_inputs = {digest(r['title']+'\n'+r['text']):i for i,r in enumerate(rows[:completed])}
        for start in range(completed, len(rows), 16):
            batch = rows[start:start+16]
            new = []
            for offset, row in enumerate(batch):
                key = digest(row["title"]+'\n'+row["text"])
                if key in reusable:
                    vectors[start+offset] = old_vectors[reusable[key]]; reuse += 1
                elif key in candidate_inputs:
                    vectors[start+offset] = vectors[candidate_inputs[key]]; reuse += 1
                else:
                    new.append((offset,row["title"]+'\n'+row["text"]))
            if new:
                encoded = encoder.encode([text for _,text in new])
                for i,(offset,_) in enumerate(new):
                    vectors[start+offset] = encoded[i]
            vectors.flush()
            with vector_path.open('r+b') as vector_stream:
                os.fsync(vector_stream.fileno())
            candidate_inputs.update({digest(row['title']+'\n'+row['text']):start+i for i,row in enumerate(batch)})
            checkpoint("embedding", embedded_rows=start+len(batch), reused_vectors=reuse)
            if start % 256 == 0:
                tracker.check(8*1024*1024, phase="batched_embeddings")
                print(f"Embeddings {start+len(batch)}/{len(rows)}; reused {reuse}", flush=True)
        del vectors
        old_vectors._mmap.close()
        import faiss
        vectors = np.load(vector_path, mmap_mode="r", allow_pickle=False)
        index = faiss.IndexFlatIP(384)
        index.add(vectors)
        faiss.write_index(index, str(staged / "index.faiss"))
        vectors._mmap.close()
        checkpoint("indexed", reembedded_vectors=len(rows)-reuse)
    if state["stage"] == "indexed":
        graph = {**parent_manifest["graph"], "ownership": "split_structured_plus_document_overlay", "document_graph_in_knowledge_db": True, "document_graph": state["document_graph"]}
        descriptor = _build_descriptor_for_staged_dir(store_root=root, staged_dir=staged, final_dir=final, structured_db=stores.structured_db, knowledge_db=know, final_knowledge_db=final/'knowledge.sqlite', graph_db=stores.graph_db, structured_role=stores.structured_role, graph_role=stores.graph_role, encoder_metadata=encoder.metadata, backend="faiss", dimensions=384, mapping=mapping, exclusions=0, graph=graph, parent_generation=parent.name, recovery={"predecessor_generation":parent.name,"predecessor_manifest_hash":pointer["manifest_hash"],"rollback_eligible":True,"strategy":"isolated_prepared_knowledge_candidate"}, publication_state="staged", source_generation_for_structured=parent.name, extra={"reused_vectors":reuse,"reembedded_vectors":len(rows)-reuse,"implementation_only":True,"final_testing":"awaiting_explicit_owner_authorization","production_acceptance":False,"independent_human_acceptance":False})
        atomic_json(staged / 'manifest.json', descriptor)
        tracker.check(0,phase="candidate_final_capacity",knowledge_only_bytes=disk_bytes(staged))
        # Existing model-free payload validator is an artifact construction guard.
        from dataclasses import replace
        staged_stores = replace(stores, knowledge_db=know, vectors_path=staged/'vectors.npy', faiss_path=staged/'index.faiss')
        payload, _, _ = validate_index_payload(staged_stores, descriptor)
        payload._mmap.close()
        require_expected_parent(root)
        if file_digest(root/'data/indexes/active.json') != active_sha:
            raise ValueError("Active pointer changed")
        if not staged.resolve().is_relative_to(work.resolve()) or final.resolve().parent != (root/'data/indexes').resolve():
            raise ValueError('Candidate promotion target escaped its owned workspace')
        os.replace(staged, final)
        tracker.track(final)
        result = {"generation":generation,"manifest_sha256":file_digest(final/'manifest.json'),"parent_generation":parent.name,"runtime_fingerprint":implementation_digest(),"documents":document_count,"chunks":len(rows),"assets":{p.name:{"bytes":p.stat().st_size,"sha256":file_digest(p)} for p in final.iterdir() if p.is_file()},"reused_vectors":reuse,"reembedded_vectors":len(rows)-reuse,"activated":False,"tests_executed":False,"final_testing":"requires explicit owner authorization","production_acceptance":False,"independent_human_acceptance":False,"active_pointer_sha256":active_sha,"capacity":tracker.summary()}
        atomic_json(report/'candidate-result.json',result)
        checkpoint("implementation_candidate_constructed", result=result)
        return result
    if state["stage"] == "implementation_candidate_constructed":
        return state["result"]
    raise RuntimeError(f"Unexpected construction stage: {state['stage']}")
