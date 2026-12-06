from __future__ import annotations

from collections import Counter, OrderedDict
from contextlib import ExitStack
import json
import os
import sqlite3
import time
import threading
import uuid
from pathlib import Path
from typing import Any

import numpy as np

from ..common import atomic_json, digest, disk_bytes, file_digest, utcnow
from ..graph import build_document_graph, build_evidence_graph, verify_graph_integrity
from ..ingest.registry import Registry
from ..ingest.safe import Budget, TransactionBudgetGuard
from ..normalize.text import chunk, clean, normalized_words
from ..storage.database import connect
from ..storage.descriptor import (
    DESCRIPTOR_FORMAT_V1,
    DESCRIPTOR_FORMAT_V2,
    KNOWLEDGE_SOURCE_IDS,
    PATH_A_MAX_KNOWLEDGE_BYTES,
    PATH_A_MAX_WORKSPACE_BYTES,
    GenerationStores,
    StagingBudgetTracker,
    _build_descriptor_for_staged_dir,
    activate_generation,
    build_knowledge_database,
    cleanup_failed_artifacts,
    cleanup_owned_path,
    read_generation_pointer,
    relative_asset_path,
    resolve_store_root,
    resolve_writer_state,
    validate_v2_descriptor,
)
from .embedding import Encoder
from ..storage.ownership import serialized_writer, generation_pin, object_pin, require_expected_parent, record_published_parent
from ..storage.payload import validate_index_payload

@serialized_writer
def build_index(
    root: Path,
    encoder: Encoder,
    backend: str = "faiss",
    *,
    fail_at: str | None = None,
    allow_legacy_v1_downgrade: bool = False,
) -> dict[str, Any]:
    writer_state = resolve_writer_state(root)
    if writer_state["active_format"] == DESCRIPTOR_FORMAT_V2 and not allow_legacy_v1_downgrade:
        raise ValueError(
            "Active generation uses Generation Descriptor V2; build_index() refuses accidental V2->V1 downgrade. "
            "Use publish_knowledge_update(), publish_structured_update(), or refresh_metadata()."
        )
    source_db = root / "data/databases/intelligence.sqlite"
    if not source_db.is_file():
        raise FileNotFoundError(f"Root writer database is missing or retired: {source_db}")
    started = time.perf_counter()
    budget = Budget(root, 0, Registry().limits["disk_bytes"])
    budget.reserve_bytes = 8*1024**3
    budget.check_disk()
    guard = TransactionBudgetGuard(budget)
    new_gen = "generation-" + uuid.uuid4().hex
    staging_root = root / "data/indexes/.staging"
    staging_work = staging_root / f"v1-{new_gen}"
    staged_dir = staging_work / new_gen
    staged_dir.mkdir(parents=True, exist_ok=True)
    target_dir = root / "data/indexes" / new_gen
    stage_db = staged_dir / "metadata.sqlite"
    spool = staged_dir / "vectors.f32"
    matrix: np.memmap | None = None
    promoted = False
    pointer_swapped = False
    completed = False
    try:
        budget.check_disk(source_db.stat().st_size)
        with connect(source_db, True) as source:
            target = sqlite3.connect(stage_db)
            try:
                source.backup(target)
            finally:
                target.close()
        mapping = []
        exclusions = 0
        # Write vector batches to a disk spool rather than keeping the corpus in RAM.
        with connect(stage_db) as db, spool.open("wb") as vectors:
            # Bounded maintenance cache for full-source FK/B-tree validation. This
            # does not alter per-request read-only connection memory limits.
            db.execute("PRAGMA cache_size=-262144")
            db.execute("DELETE FROM chunk_fts")
            db.execute("DELETE FROM chunks")
            docs = db.execute("SELECT d.*,s.kind FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready' ORDER BY d.id")
            batch = []
            for doc in docs:
                text, reasons = clean(doc["body"])
                for reason in reasons:
                    db.execute("INSERT INTO exclusions VALUES(?,?,?)", (doc["snapshot_id"], doc["id"], reason))
                    exclusions += 1
                for ordinal, (excerpt, tokens) in enumerate(chunk(text, doc["title"], encoder)):
                    text_hash = digest(excerpt)
                    chunk_id = digest(doc["id"] + str(ordinal) + text_hash + json.dumps(encoder.metadata, sort_keys=True))
                    db.execute("INSERT INTO chunks VALUES(?,?,?,?,?,?)", (chunk_id, doc["id"], ordinal, excerpt, tokens, text_hash))
                    db.execute("INSERT INTO chunk_fts VALUES(?,?,?)", (chunk_id, doc["title"], excerpt))
                    mapping.append({"chunk_id":chunk_id, "text_hash":text_hash})
                    batch.append(doc["title"] + "\n" + excerpt)
                    if len(batch) == 16:
                        encoder.encode(batch).tofile(vectors)
                        batch = []
                    guard(65536)
                if len(mapping) > 1000000:
                    raise ValueError("Index row ceiling exceeded; review budget before raising")
            if batch:
                encoder.encode(batch).tofile(vectors)
            graph_stats = build_evidence_graph(db,resource_check=guard)
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Invalid staged metadata")
            snapshots = [dict(row) for row in db.execute("SELECT id,source_id,revision,sha256,kind FROM snapshots WHERE active=1 ORDER BY id")]
        if not mapping:
            raise ValueError("No curated chunks to index")
        spool_bytes = spool.stat().st_size + 1024
        matrix = np.memmap(spool, dtype=np.float32, mode="r", shape=(len(mapping),encoder.dimensions))
        guard(spool_bytes)
        np.save(staged_dir / "vectors.npy", matrix, allow_pickle=False)
        if backend == "faiss":
            guard(spool_bytes)
            import faiss
            index = faiss.IndexFlatIP(encoder.dimensions)
            for start in range(0, len(matrix), 1024):
                index.add(np.ascontiguousarray(matrix[start:start+1024]))
            faiss.write_index(index, str(staged_dir / "index.faiss"))
        elif backend != "numpy-fixture":
            raise ValueError("Unsupported backend")
        elif not encoder.metadata.get("fixture"):
            raise ValueError("NumPy fixture backend cannot be used for a production model")
        del matrix
        matrix = None
        spool.unlink(missing_ok=True)
        guard(0)
        manifest = {"format":1, "created_at":utcnow(), "encoder":encoder.metadata, "backend":backend, "mapping":mapping, "snapshots":snapshots, "count":len(mapping), "dimensions":encoder.dimensions, "exclusions":exclusions, "graph":graph_stats, "seconds":time.perf_counter()-started, "files":{p.name:file_digest(p) for p in staged_dir.iterdir() if p.is_file()}}
        atomic_json(staged_dir / "manifest.json", manifest)
        # Validate the complete staged generation before promoting to data/indexes.
        Index(staged_dir, encoder, store_root=root).close()
        budget.check_disk()
        if fail_at == "before_promote":
            raise OSError("Synthetic failure before promoting V1 build")
        os.replace(staged_dir, target_dir)
        promoted = True
        if fail_at == "after_promote":
            raise OSError("Synthetic failure after promoting V1 build")
        if fail_at == "before_pointer":
            raise OSError("Synthetic failure before pointer activation")
        budget.check_disk()
        require_expected_parent(root)
        atomic_json(root / "data/indexes/active.json", {"generation":target_dir.name, "manifest_hash":digest((target_dir / "manifest.json").read_bytes())})
        record_published_parent(root)
        pointer_swapped = True
        if fail_at == "after_pointer":
            raise OSError("Synthetic failure after pointer activation")
        completed = True
        return {**{k:v for k,v in manifest.items() if k != "mapping"}, "generation":target_dir.name, "disk_bytes":disk_bytes(target_dir)}
    finally:
        if matrix is not None:
            del matrix
        if not completed and promoted and not pointer_swapped:
            cleanup_failed_artifacts(root, target_dir=target_dir)
        cleanup_owned_path(root, staging_work)
        if staging_root.exists() and not any(staging_root.iterdir()):
            staging_root.rmdir()

class Index:
    def __init__(self, directory: Path, encoder: Encoder, *, store_root: Path | None = None) -> None:
        self._generation_pin = generation_pin(resolve_store_root(directory, store_root), directory.name)
        self._generation_pin.__enter__()
        try:
            self.directory = directory
            self.manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
            m = self.manifest
            fmt = m.get("format")
            if fmt == DESCRIPTOR_FORMAT_V1:
                if m["encoder"] != encoder.metadata or m["dimensions"] != encoder.dimensions:
                    raise ValueError("Index/model metadata mismatch; rebuild required")
                for name, expected in m["files"].items():
                    if Path(name).name != name or file_digest(directory / name) != expected:
                        raise ValueError("Index artifact hash mismatch")
                meta_db = (directory / "metadata.sqlite").resolve()
                self.stores = GenerationStores(
                    format=DESCRIPTOR_FORMAT_V1,
                    generation=directory.name,
                    directory=directory.resolve(),
                    store_root=resolve_store_root(directory, store_root),
                    structured_db=meta_db,
                    knowledge_db=meta_db,
                    graph_db=meta_db,
                    vectors_path=(directory / "vectors.npy").resolve(),
                    faiss_path=(directory / "index.faiss").resolve() if m["backend"] == "faiss" else None,
                    manifest_path=(directory / "manifest.json").resolve(),
                    citation_namespace=f"neuropwn:v1:{directory.name}",
                    structured_role="monolithic_v1",
                    graph_role="shared_with_structured",
                    publication_state="published",
                )
            elif fmt == DESCRIPTOR_FORMAT_V2:
                self.stores = validate_v2_descriptor(directory, m, encoder, store_root=store_root)
            else:
                raise ValueError("Index/model metadata mismatch; rebuild required")

            self._object_pins = ExitStack()
            for path in {self.stores.structured_db,self.stores.knowledge_db,self.stores.graph_db}:
                self._object_pins.enter_context(object_pin(self.stores.store_root,path))
            self.vectors, self.faiss, all_rows = validate_index_payload(self.stores, m)
            self.discovery_path = None
            self.discovery_products: set[str] = set()
            discovery_meta = m.get('discovery')
            if discovery_meta:
                from ..storage.descriptor import resolve_contained_asset
                path = resolve_contained_asset(self.stores.store_root, discovery_meta['path'], forbid_writer_db=True)
                projection_generation=discovery_meta.get('projection_generation',self.stores.generation)
                from ..storage.descriptor import validate_generation_name
                validate_generation_name(projection_generation)
                if projection_generation!=self.stores.generation:
                    if m.get('parent_generation')!=projection_generation:raise ValueError('Projection reuse requires its original parent generation')
                    parent=json.loads((self.stores.store_root/'data/indexes'/projection_generation/'manifest.json').read_text(encoding='utf-8'))
                    if any(parent.get('discovery',{}).get(k)!=discovery_meta.get(k) for k in ('path','sha256','bytes')) or parent['stores']['structured']['sha256']!=m['stores']['structured']['sha256']:
                        raise ValueError('Projection reuse must preserve parent source/store binding')
                expected_parent = (self.stores.store_root/'data/discovery'/projection_generation).resolve()
                if path.parent != expected_parent or path.stat().st_size != discovery_meta['bytes'] or file_digest(path) != discovery_meta['sha256']:
                    raise ValueError('Discovery sidecar integrity mismatch')
                with sqlite3.connect(path.as_uri()+'?mode=ro',uri=True) as side:
                    side.execute('PRAGMA temp_store=MEMORY')
                    binding = json.loads(side.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
                    self.discovery_products = {str(r[0]).strip().casefold() for r in side.execute("SELECT product FROM identities UNION SELECT coordinate FROM identities UNION SELECT purl FROM identities") if r[0] and str(r[0]).strip()}
                if binding['generation'] != projection_generation or binding['structured_sha256'] != m['stores']['structured']['sha256']:
                    raise ValueError('Discovery generation/store binding mismatch')
                self._object_pins.enter_context(object_pin(self.stores.store_root,path))
                self.discovery_path = path
                from dataclasses import replace
                self.stores = replace(self.stores, discovery_db=path)
            self.encoder = encoder
            self._query_vector_cache: OrderedDict[tuple[str,str],np.ndarray] = OrderedDict()
            self._query_vector_lock = threading.Lock()
            self._query_vector_cache_hits = 0
            self._query_vector_cache_misses = 0
            self.id_to_pos: dict[str, int] = {row["chunk_id"]: i for i, row in enumerate(m["mapping"])}
            self.chunk_rows: dict[str, dict[str, Any]] = {
                r["chunk_id"]: r for r in all_rows if r["active"] == 1 and r["status"] == "ready"
            }
            self._all_chunk_ids: frozenset[str] = frozenset(self.chunk_rows)
            self.chunk_words: dict[str, frozenset[str]] = {}
            df: Counter[str] = Counter()
            for cid, row in self.chunk_rows.items():
                words = frozenset(normalized_words(f"{row['title']} {row['section']} {row['text']}"))
                self.chunk_words[cid] = words
                df.update(words)
            self.token_df: Counter[str] = df
            self.total_chunks: int = len(self.chunk_rows)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Release memory-mapped vector and FAISS index handles cleanly."""
        vec = getattr(self, "vectors", None)
        mmap_obj = getattr(vec, "_mmap", None)
        base_mmap = getattr(getattr(vec, "base", None), "_mmap", None)
        self.vectors = None  # type: ignore[assignment]
        self.faiss = None
        if hasattr(self, "chunk_rows"):
            self.chunk_rows.clear()
        if hasattr(self, "chunk_words"):
            self.chunk_words.clear()
        if mmap_obj is not None:
            mmap_obj.close()
        if base_mmap is not None and base_mmap is not mmap_obj:
            base_mmap.close()
        object_pins = getattr(self, '_object_pins', None)
        self._object_pins = None
        if object_pins is not None:
            object_pins.close()
        pin = getattr(self, '_generation_pin', None)
        self._generation_pin = None
        if pin is not None:
            pin.__exit__(None, None, None)

    @classmethod
    def from_pointer(cls, root: Path, encoder: Encoder, *, pointer_file: str = "active.json") -> Index:
        directory, _, _ = read_generation_pointer(root, pointer_file=pointer_file)
        return cls(directory, encoder, store_root=root)

    @classmethod
    def active(cls, root: Path, encoder: Encoder) -> Index:
        return cls.from_pointer(root, encoder, pointer_file="active.json")

    def _query_vector(self, text: str) -> np.ndarray:
        """Memoize immutable model outputs only, never responses or rankings."""
        if not self.manifest.get('retrieval_quality') or self.encoder.metadata.get('fixture'):
            return self.encoder.encode([text],query=True)
        key=(digest(json.dumps(self.encoder.metadata,sort_keys=True)),text)
        with self._query_vector_lock:
            cached=self._query_vector_cache.get(key)
            if cached is not None:
                self._query_vector_cache.move_to_end(key);self._query_vector_cache_hits+=1
                return cached.copy()
            self._query_vector_cache_misses+=1
        value=self.encoder.encode([text],query=True).copy()
        value.setflags(write=False)
        with self._query_vector_lock:
            self._query_vector_cache[key]=value;self._query_vector_cache.move_to_end(key)
            while len(self._query_vector_cache)>128:self._query_vector_cache.popitem(last=False)
        return value.copy()

    def semantic_with_scores(self, text: str, eligible: set[str] | frozenset[str], top_k: int = 20, *, score_candidates: dict[str,float] | None = None, candidate_ids: list[str] | None = None) -> list[tuple[str, float]]:
        # Metadata filters are applied before candidate truncation.
        if not eligible:
            return []
        total = len(self.manifest["mapping"])
        is_all = eligible is self._all_chunk_ids or len(eligible) == total
        query = self._query_vector(text)
        if score_candidates is not None:
            for cid in dict.fromkeys(candidate_ids or []):
                if cid in eligible and cid in self.id_to_pos:
                    score_candidates[cid] = float(self.vectors[self.id_to_pos[cid]] @ query[0])
        if self.faiss is not None:
            if is_all:
                scores, positions = self.faiss.search(query, min(top_k, total))
                ranked = [(int(p), float(s)) for p, s in zip(positions[0], scores[0]) if p >= 0]
            else:
                import faiss
                rows = sorted(self.id_to_pos[cid] for cid in eligible if cid in self.id_to_pos)
                if not rows:
                    return []
                filtered = faiss.IndexFlatIP(self.encoder.dimensions)
                filtered.add(np.ascontiguousarray(self.vectors[rows]))
                scores, positions = filtered.search(query, min(top_k, len(rows)))
                ranked = [(rows[p], float(s)) for p, s in zip(positions[0], scores[0]) if p >= 0]
        else:
            rows = list(range(total)) if is_all else sorted(self.id_to_pos[cid] for cid in eligible if cid in self.id_to_pos)
            if not rows:
                return []
            scores = self.vectors[rows] @ query[0]
            ranked = sorted(zip(rows, scores.tolist()), key=lambda pair: (-pair[1], pair[0]))[:top_k]
        return [(self.manifest["mapping"][i]["chunk_id"], float(score)) for i, score in ranked]

    def semantic(self, text: str, eligible: set[str], top_k: int = 20) -> list[str]:
        return [chunk_id for chunk_id, _ in self.semantic_with_scores(text, eligible, top_k=top_k)]


@serialized_writer
def refresh_metadata(
    root: Path,
    encoder: Encoder,
    *,
    pointer_file: str = "active.json",
    fail_at: str | None = None,
    knowledge_cap_bytes: int = PATH_A_MAX_KNOWLEDGE_BYTES,
    workspace_cap_bytes: int = PATH_A_MAX_WORKSPACE_BYTES,
) -> dict[str, Any]:
    """Reuse exact embedding inputs, including content-identical snapshot rekeys.

    Supports both legacy V1 generations and Path A V2 split-store generations.
    Regenerate chunks with the current tokenizer/preprocessing and compare every
    old input before reusing any vector. Changed content requires a full build
    or split knowledge/structured publisher. New document/chunk IDs and citations
    always refer to the current active snapshots without V2->V1 downgrade.
    """
    import inspect

    started = time.perf_counter()
    prev_dir, prev_ptr, prev_manifest = read_generation_pointer(root, pointer_file=pointer_file)
    previous = Index(prev_dir, encoder, store_root=root)
    new_gen = "generation-" + uuid.uuid4().hex
    staging_root = root / "data/indexes/.staging"
    staging_work: Path | None = None
    target_dir: Path | None = None
    matrix: np.ndarray | None = None
    promoted = False
    pointer_swapped = False
    completed = False
    try:
        doc_sql = (
            "SELECT d.*,s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id "
            "WHERE s.active=1 AND s.status='ready' ORDER BY d.id"
        )
        identity_fields = ("source_id", "source_url", "title", "section", "language", "text_hash", "license", "body")
        identity = lambda row: tuple(row[k] for k in identity_fields)

        if previous.stores.format == DESCRIPTOR_FORMAT_V2:
            old_db_path = previous.stores.knowledge_db
            root_db = root / "data/databases/intelligence.sqlite"
            if root_db.is_file():
                snap_q = "SELECT id, source_id, revision, sha256 FROM snapshots WHERE active=1 AND status='ready' ORDER BY id"
                with connect(previous.stores.structured_db, True) as sconn, connect(root_db, True) as rconn:
                    s_snaps = [tuple(r) for r in sconn.execute(snap_q) if r["source_id"] not in KNOWLEDGE_SOURCE_IDS]
                    r_snaps = [tuple(r) for r in rconn.execute(snap_q) if r["source_id"] not in KNOWLEDGE_SOURCE_IDS]
                if s_snaps != r_snaps:
                    raise ValueError(
                        "Root database structured snapshots diverged from active V2 structured store; "
                        "use publish_structured_update() instead of refresh_metadata()."
                    )
                current_doc_src = root_db
            else:
                current_doc_src = old_db_path

            with connect(old_db_path, True) as old, connect(current_doc_src, True) as current:
                old_docs = {identity(r): dict(r) for r in old.execute(doc_sql)}
                new_docs = [dict(r) for r in current.execute(doc_sql)]
                if len(old_docs) != len(new_docs) or set(old_docs) != {identity(r) for r in new_docs}:
                    raise ValueError("Curated documents changed; full build-index or publish_knowledge_update required")
                prepared = []
                mapping = []
                positions = []
                exclusions = []
                rekeys = {}
                for doc in new_docs:
                    prior = old_docs[identity(doc)]
                    if prior["id"] != doc["id"]:
                        rekeys[prior["id"]] = doc["id"]
                    text, reasons = clean(doc["body"])
                    exclusions.extend((doc["snapshot_id"], doc["id"], reason) for reason in reasons)
                    expected = [
                        tuple(r)
                        for r in old.execute(
                            "SELECT id,ordinal,text,token_count,text_hash FROM chunks WHERE document_id=? ORDER BY ordinal",
                            (prior["id"],),
                        )
                    ]
                    regenerated = list(chunk(text, doc["title"], encoder))
                    if len(expected) != len(regenerated):
                        raise ValueError("Curated documents changed preprocessing; full build-index required")
                    for ordinal, (excerpt, tokens) in enumerate(regenerated):
                        text_hash = digest(excerpt)
                        suffix = str(ordinal) + text_hash + json.dumps(encoder.metadata, sort_keys=True)
                        old_id = digest(prior["id"] + suffix)
                        if expected[ordinal] != (old_id, ordinal, excerpt, tokens, text_hash):
                            raise ValueError("Curated documents changed chunk inputs; full build-index required")
                        new_id = digest(doc["id"] + suffix)
                        prepared.append((new_id, doc["id"], ordinal, excerpt, tokens, text_hash, doc["title"]))
                        mapping.append({"chunk_id": new_id, "text_hash": text_hash})
                        positions.append(previous.id_to_pos[old_id])
            if not mapping:
                raise ValueError("No compatible curated chunks to index")

            staging_work = staging_root / f"refresh-v2-{new_gen}"
            staged_dir = staging_work / new_gen
            staged_dir.mkdir(parents=True, exist_ok=True)
            target_dir = root / "data/indexes" / new_gen
            tracker = StagingBudgetTracker(
                root,
                staging_work,
                knowledge_cap_bytes=knowledge_cap_bytes,
                workspace_cap_bytes=workspace_cap_bytes,
            )
            tracker.check(0, phase="v2_refresh_start")
            know_path = staged_dir / "knowledge.sqlite"
            build_knowledge_database(
                current_doc_src,
                know_path,
                tracker=tracker,
                max_bytes=knowledge_cap_bytes,
                build_doc_graph=False,
            )
            tracker.check(len(json.dumps(prepared).encode())*8+2097152,phase="before_refresh_chunk_write")
            with connect(know_path, False) as new:
                new.execute("PRAGMA cache_size=-262144")
                new.execute("DELETE FROM chunk_fts")
                new.execute("DELETE FROM chunks")
                new.executemany("INSERT INTO chunks VALUES(?,?,?,?,?,?)", (row[:6] for row in prepared))
                new.executemany("INSERT INTO chunk_fts VALUES(?,?,?)", ((row[0], row[6], row[3]) for row in prepared))
                new.execute("DELETE FROM exclusions")
                new.executemany("INSERT INTO exclusions VALUES(?,?,?)", exclusions)
                doc_graph_meta = build_document_graph(new, preserve_created_from=old_db_path,resource_check=lambda n: tracker.check(n,phase="refresh_document_graph_write"))
                doc_graph_check = verify_graph_integrity(new)
                if not doc_graph_check.get("valid") or new.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ValueError("Invalid refreshed V2 knowledge/graph database")
                if new.execute("PRAGMA foreign_key_check").fetchall():
                    raise ValueError("Refreshed V2 knowledge DB failed foreign_key_check")

            with connect(previous.stores.graph_db, True) as gdb:
                graph_meta = verify_graph_integrity(gdb)
                if not graph_meta.get("valid"):
                    raise ValueError("Parent structured/graph store failed integrity check")
            combined_graph_meta = {
                **graph_meta,
                "ownership": "split_structured_plus_document_overlay",
                "document_graph_in_knowledge_db": True,
                "document_graph": doc_graph_meta,
            }
            tracker.check(len(positions)*encoder.dimensions*4*3+1048576,phase="before_refresh_vectors")
            matrix = np.ascontiguousarray(previous.vectors[positions])
            np.save(staged_dir / "vectors.npy", matrix, allow_pickle=False)
            if previous.manifest["backend"] == "faiss":
                import faiss

                faiss_idx = faiss.IndexFlatIP(encoder.dimensions)
                faiss_idx.add(matrix)
                faiss.write_index(faiss_idx, str(staged_dir / "index.faiss"))
            del matrix
            matrix = None
            tracker.check(0, phase="v2_refresh_assets_built", knowledge_only_bytes=disk_bytes(staged_dir))
            preproc_sha = digest(inspect.getsource(clean) + inspect.getsource(chunk))
            descriptor = _build_descriptor_for_staged_dir(
                store_root=root,
                staged_dir=staged_dir,
                final_dir=target_dir,
                structured_db=previous.stores.structured_db,
                knowledge_db=know_path,
                final_knowledge_db=target_dir / "knowledge.sqlite",
                graph_db=previous.stores.graph_db,
                structured_role=previous.stores.structured_role,
                graph_role=previous.stores.graph_role,
                encoder_metadata=encoder.metadata,
                backend=previous.manifest["backend"],
                dimensions=encoder.dimensions,
                mapping=mapping,
                exclusions=len(exclusions),
                graph=combined_graph_meta,
                parent_generation=previous.directory.name,
                recovery={
                    "predecessor_generation": previous.directory.name,
                    "predecessor_manifest_hash": prev_ptr["manifest_hash"],
                    "rollback_eligible": True,
                    "strategy": "v2_metadata_refresh",
                },
                publication_state="published",
                source_generation_for_structured=(
                    previous.manifest.get("source_generation_for_structured") or previous.directory.name
                ),
                extra={
                    "seconds": time.perf_counter() - started,
                    "vector_reuse_from": previous.directory.name,
                    "document_rekeys": rekeys,
                    "reused_vectors": len(mapping),
                    "reembedded_vectors": 0,
                    "preprocessing_sha256": preproc_sha,
                    "compatibility": "Exact model metadata and regenerated title/chunk inputs; vectors reordered for current IDs.",
                },
            )
            tracker.check(len(json.dumps(descriptor).encode())*2+1048576,phase="before_refresh_descriptor")
            atomic_json(staged_dir / "manifest.json", descriptor)
            if fail_at == "before_promote":
                raise OSError("Synthetic failure before promoting refreshed V2 generation")
            tracker.check(0,phase="before_refresh_promotion")
            os.replace(staged_dir, target_dir)
            tracker.track(target_dir)
            promoted = True
            if fail_at == "after_promote":
                raise OSError("Synthetic failure right after promoting refreshed V2 generation")
            Index(target_dir, encoder, store_root=root).close()
            if fail_at == "before_pointer":
                raise OSError("Synthetic failure before pointer activation")
            tracker.check(0,phase="before_refresh_pointer")
            activate_generation(root, target_dir.name, encoder=encoder, pointer_file=pointer_file)
            record_published_parent(root, pointer_file)
            pointer_swapped = True
            if fail_at == "after_pointer":
                raise OSError("Synthetic failure after pointer activation")
            completed = True
            return {
                k: v
                for k, v in {
                    **descriptor,
                    "generation": target_dir.name,
                    "structured_db": relative_asset_path(root, previous.stores.structured_db),
                    "structured_duplicated": False,
                    "disk_bytes": disk_bytes(target_dir),
                }.items()
                if k != "mapping"
            }

        source_path = root / "data/databases/intelligence.sqlite"
        if not source_path.is_file():
            raise FileNotFoundError(f"Root writer database is missing or retired: {source_path}")
        with connect(previous.directory / "metadata.sqlite", True) as old, connect(source_path, True) as current:
            old_docs = {identity(r): dict(r) for r in old.execute(doc_sql)}
            new_docs = [dict(r) for r in current.execute(doc_sql)]
            if len(old_docs) != len(new_docs) or set(old_docs) != {identity(r) for r in new_docs}:
                raise ValueError("Curated documents changed; full build-index required")
            prepared = []
            mapping = []
            positions = []
            exclusions = []
            rekeys = {}
            for doc in new_docs:
                prior = old_docs[identity(doc)]
                if prior["id"] != doc["id"]:
                    rekeys[prior["id"]] = doc["id"]
                text, reasons = clean(doc["body"])
                exclusions.extend((doc["snapshot_id"], doc["id"], reason) for reason in reasons)
                expected = [
                    tuple(r)
                    for r in old.execute(
                        "SELECT id,ordinal,text,token_count,text_hash FROM chunks WHERE document_id=? ORDER BY ordinal",
                        (prior["id"],),
                    )
                ]
                regenerated = list(chunk(text, doc["title"], encoder))
                if len(expected) != len(regenerated):
                    raise ValueError("Curated documents changed preprocessing; full build-index required")
                for ordinal, (excerpt, tokens) in enumerate(regenerated):
                    text_hash = digest(excerpt)
                    suffix = str(ordinal) + text_hash + json.dumps(encoder.metadata, sort_keys=True)
                    old_id = digest(prior["id"] + suffix)
                    if expected[ordinal] != (old_id, ordinal, excerpt, tokens, text_hash):
                        raise ValueError("Curated documents changed chunk inputs; full build-index required")
                    new_id = digest(doc["id"] + suffix)
                    prepared.append((new_id, doc["id"], ordinal, excerpt, tokens, text_hash, doc["title"]))
                    mapping.append({"chunk_id": new_id, "text_hash": text_hash})
                    positions.append(previous.id_to_pos[old_id])
        if not mapping:
            raise ValueError("No compatible curated chunks to index")
        budget = Budget(root, 0, Registry().limits["disk_bytes"])
        budget.reserve_bytes = 8*1024**3
        budget.check_disk(
            source_path.stat().st_size
            + sum((previous.directory / n).stat().st_size for n in ("vectors.npy", "index.faiss") if (previous.directory / n).exists())
            + 10485760
        )
        staging_work = staging_root / f"refresh-v1-{new_gen}"
        staged_dir = staging_work / new_gen
        staged_dir.mkdir(parents=True, exist_ok=True)
        target_dir = root / "data/indexes" / new_gen
        with connect(source_path, True) as source:
            target = sqlite3.connect(staged_dir / "metadata.sqlite")
            try:
                source.backup(target)
            finally:
                target.close()
        with connect(staged_dir / "metadata.sqlite") as new:
            new.execute("PRAGMA cache_size=-262144")
            new.execute("DELETE FROM chunk_fts")
            new.execute("DELETE FROM chunks")
            new.executemany("INSERT INTO chunks VALUES(?,?,?,?,?,?)", (row[:6] for row in prepared))
            new.executemany("INSERT INTO chunk_fts VALUES(?,?,?)", ((row[0], row[6], row[3]) for row in prepared))
            new.execute("DELETE FROM exclusions")
            new.executemany("INSERT INTO exclusions VALUES(?,?,?)", exclusions)
            snapshots = [dict(r) for r in new.execute("SELECT id,source_id,revision,sha256,kind FROM snapshots WHERE active=1 ORDER BY id")]
            from ..graph import verify_graph_integrity as _verify_graph

            graph = _verify_graph(new)
            if not graph["valid"] or new.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Invalid updated metadata/graph")
        matrix = np.ascontiguousarray(previous.vectors[positions])
        np.save(staged_dir / "vectors.npy", matrix, allow_pickle=False)
        if previous.manifest["backend"] == "faiss":
            import faiss

            index = faiss.IndexFlatIP(encoder.dimensions)
            index.add(matrix)
            faiss.write_index(index, str(staged_dir / "index.faiss"))
        del matrix
        matrix = None
        manifest = {
            **previous.manifest,
            "created_at": utcnow(),
            "snapshots": snapshots,
            "graph": graph,
            "seconds": time.perf_counter() - started,
            "vector_reuse_from": previous.directory.name,
            "mapping": mapping,
            "count": len(mapping),
            "exclusions": len(exclusions),
            "document_rekeys": rekeys,
            "reused_vectors": len(mapping),
            "reembedded_vectors": 0,
            "preprocessing_sha256": digest(inspect.getsource(clean) + inspect.getsource(chunk)),
            "compatibility": "Exact model metadata and regenerated title/chunk inputs; vectors reordered for current IDs.",
            "files": {p.name: file_digest(p) for p in staged_dir.iterdir() if p.is_file()},
        }
        atomic_json(staged_dir / "manifest.json", manifest)
        Index(staged_dir, encoder, store_root=root).close()
        budget.check_disk()
        if fail_at == "before_promote":
            raise OSError("Synthetic failure before promoting refreshed V1 generation")
        os.replace(staged_dir, target_dir)
        promoted = True
        if fail_at == "after_promote":
            raise OSError("Synthetic failure right after promoting refreshed V1 generation")
        if fail_at == "before_pointer":
            raise OSError("Synthetic failure before pointer activation")
        atomic_json(
            root / "data/indexes" / pointer_file,
            {"generation": target_dir.name, "manifest_hash": file_digest(target_dir / "manifest.json")},
        )
        record_published_parent(root)
        pointer_swapped = True
        if fail_at == "after_pointer":
            raise OSError("Synthetic failure after pointer activation")
        completed = True
        return {k: v for k, v in {**manifest, "generation": target_dir.name, "disk_bytes": disk_bytes(target_dir)}.items() if k != "mapping"}
    finally:
        if matrix is not None:
            del matrix
        previous.close()
        if not completed and promoted and not pointer_swapped and target_dir is not None:
            cleanup_failed_artifacts(root, target_dir=target_dir)
        if staging_work is not None:
            cleanup_owned_path(root, staging_work)
        if staging_root.exists() and not any(staging_root.iterdir()):
            staging_root.rmdir()
