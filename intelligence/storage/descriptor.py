"""Production Generation Descriptor V2, bounded Path A staging, and split-store validation."""
from __future__ import annotations

import inspect
import json
import os
import re
import shutil
import sqlite3
import uuid
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from ..common import atomic_json, digest, disk_bytes, file_digest, implementation_digest, utcnow
from ..graph import build_document_graph, build_evidence_graph, get_related_evidence, verify_graph_integrity
from ..ingest.registry import Registry
from ..ingest.safe import Budget, ResourceLimit, TransactionBudgetGuard
from ..normalize.applicability import query_product_evidence
from ..normalize.text import chunk, clean
from .database import connect, import_snapshot, source_coverage_summary
from .ownership import serialized_writer, generation_pin, require_expected_parent, record_published_parent, ReferenceState, reference_state, object_pin

DESCRIPTOR_FORMAT_V1 = 1
DESCRIPTOR_FORMAT_V2 = 2

PATH_A_MAX_KNOWLEDGE_BYTES = 512 * 1024 * 1024
PATH_A_MAX_WORKSPACE_BYTES = 256 * 1024 * 1024
PATH_A_MAX_COMBINED_STAGING_BYTES = PATH_A_MAX_KNOWLEDGE_BYTES + PATH_A_MAX_WORKSPACE_BYTES
PHYSICAL_RESERVE_BYTES = 8 * 1024**3

VALID_PUBLICATION_STATES = ("staged", "sealed", "published")
KNOWLEDGE_SOURCE_IDS = frozenset({"asvs", "attack", "capec", "cheatsheets", "cwe", "wstg", "fixture"})

_GEN_NAME_RE = re.compile(r"^generation-[A-Za-z0-9_-]+$")
_REQUIRED_V2_KEYS = frozenset(
    {
        "format",
        "generation",
        "created_at",
        "publication_state",
        "citation_namespace",
        "parent_generation",
        "recovery",
        "stores",
        "schema_versions",
        "encoder",
        "model_fingerprint",
        "preprocessing_fingerprint",
        "preprocessing_sha256",
        "backend",
        "dimensions",
        "count",
        "exclusions",
        "snapshots",
        "snapshot_manifest",
        "graph",
        "files",
        "content_hashes",
        "mapping",
    }
)

# Fixed compile-time SQL table copy specs (prevents dynamic SQL construction).
_KNOWLEDGE_COPY_PRE_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "sources",
        "SELECT id, canonical_url, license_url, license_status FROM sources ORDER BY id",
        "INSERT INTO sources(id, canonical_url, license_url, license_status) VALUES(?,?,?,?)",
    ),
    (
        "snapshots",
        "SELECT id, source_id, revision, fetched_at, sha256, path, kind, active, status FROM snapshots ORDER BY id",
        "INSERT INTO snapshots(id, source_id, revision, fetched_at, sha256, path, kind, active, status) VALUES(?,?,?,?,?,?,?,?,?)",
    ),
)

_KNOWLEDGE_DOC_INSERT_SQL = (
    "INSERT INTO documents(id, snapshot_id, title, section, source_url, language, license, text_hash, "
    "body, type, external_id, trust_tier, document_version, section_path, vulnerability_category, retrieved_at, relations_json) "
    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)

_KNOWLEDGE_DOC_SELECT_V3_SQL = (
    "SELECT id, snapshot_id, title, section, source_url, language, license, text_hash, "
    "body, type, external_id, trust_tier, document_version, section_path, vulnerability_category, retrieved_at, relations_json "
    "FROM documents ORDER BY id"
)

_KNOWLEDGE_DOC_SELECT_V2_SQL = (
    "SELECT id, snapshot_id, title, section, source_url, language, license, text_hash, "
    "body, type, external_id, trust_tier, document_version, section_path, vulnerability_category, retrieved_at, '{}' "
    "FROM documents ORDER BY id"
)

_KNOWLEDGE_DOC_SELECT_V1_SQL = (
    "SELECT id, snapshot_id, title, section, source_url, language, license, text_hash, "
    "body, type, external_id, 'tier_1_authoritative', NULL, NULL, NULL, NULL, '{}' "
    "FROM documents ORDER BY id"
)

_KNOWLEDGE_COPY_POST_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "chunks",
        "SELECT id, document_id, ordinal, text, token_count, text_hash FROM chunks ORDER BY document_id, ordinal",
        "INSERT INTO chunks(id, document_id, ordinal, text, token_count, text_hash) VALUES(?,?,?,?,?,?)",
    ),
    (
        "chunk_fts",
        "SELECT chunk_id, title, text FROM chunk_fts",
        "INSERT INTO chunk_fts(chunk_id, title, text) VALUES(?,?,?)",
    ),
    (
        "exclusions",
        "SELECT snapshot_id, record_id, reason FROM exclusions",
        "INSERT INTO exclusions(snapshot_id, record_id, reason) VALUES(?,?,?)",
    ),
)

_KNOWLEDGE_COPY_SPECS: tuple[tuple[str, str, str], ...] = (
    *_KNOWLEDGE_COPY_PRE_SPECS,
    ("documents", _KNOWLEDGE_DOC_SELECT_V3_SQL, _KNOWLEDGE_DOC_INSERT_SQL),
    *_KNOWLEDGE_COPY_POST_SPECS,
)

_GRAPH_COPY_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "graph_nodes",
        "SELECT node_id, node_type, label, metadata_json FROM graph_nodes ORDER BY node_id",
        "INSERT INTO graph_nodes(node_id, node_type, label, metadata_json) VALUES(?,?,?,?)",
    ),
    (
        "graph_edges",
        "SELECT edge_id, src_id, relationship_type, dst_id, source_id, snapshot_id, evidence_reference, confidence, created_at FROM graph_edges ORDER BY edge_id",
        "INSERT INTO graph_edges(edge_id, src_id, relationship_type, dst_id, source_id, snapshot_id, evidence_reference, confidence, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    ),
)


@dataclass(frozen=True)
class GenerationStores:
    """Resolved, integrity-verified storage endpoints for one active or recovery generation."""

    format: int
    generation: str
    directory: Path
    store_root: Path
    structured_db: Path
    knowledge_db: Path
    graph_db: Path
    vectors_path: Path
    faiss_path: Path | None
    manifest_path: Path
    citation_namespace: str
    structured_role: str
    graph_role: str
    publication_state: str
    discovery_db: Path | None = None


def validate_generation_name(name: object) -> str:
    """Ensure a generation directory name is a single safe generation-* segment."""
    if not isinstance(name, str) or not _GEN_NAME_RE.fullmatch(name) or Path(name).name != name:
        raise ValueError("Invalid generation identifier")
    return name


def resolve_store_root(directory: Path, store_root: Path | None = None) -> Path:
    """Infer workspace root from `data/indexes/generation-*` when not explicitly passed."""
    if store_root is not None:
        return store_root.resolve()
    resolved = directory.resolve()
    if resolved.parent.name == "indexes" and len(resolved.parents) >= 3 and resolved.parents[1].name == "data":
        return resolved.parents[2]
    return resolved.parent


def _assert_no_symlinks(path: Path, anchor: Path) -> None:
    anchor_res = anchor.resolve()
    current = path
    while True:
        if current.is_symlink():
            raise ValueError(f"Symbolic link asset forbidden: {current}")
        if current.resolve() == anchor_res:
            break
        if current.parent == current:
            break
        current = current.parent


def resolve_contained_asset(
    store_root: Path,
    rel_path: object,
    *,
    forbid_writer_db: bool = True,
    under_dir: Path | None = None,
    require_exists: bool = True,
) -> Path:
    """Validate a relative POSIX asset path against containment and symlink traversal."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path or "\\" in rel_path or ":" in rel_path:
        raise ValueError("Asset path must be a safe relative POSIX path")
    candidate_rel = Path(rel_path)
    if candidate_rel.is_absolute() or ".." in candidate_rel.parts:
        raise ValueError(f"Asset path traversal rejected: {rel_path}")
    anchor = (under_dir if under_dir is not None else (store_root / "data")).resolve()
    candidate = store_root.resolve() / candidate_rel if under_dir is None else anchor / candidate_rel
    _assert_no_symlinks(candidate, anchor)
    resolved = candidate.resolve()
    if not resolved.is_relative_to(anchor):
        raise ValueError(f"Asset path escapes contained root: {rel_path}")
    if forbid_writer_db:
        writer_db = (store_root.resolve() / "data" / "databases" / "intelligence.sqlite").resolve()
        if resolved == writer_db:
            raise ValueError("Descriptor cannot pin mutable writer database intelligence.sqlite")
    if require_exists and not resolved.is_file():
        raise ValueError(f"Missing required generation asset: {rel_path}")
    return resolved


def relative_asset_path(store_root: Path, asset: Path) -> str:
    """Return a clean POSIX path relative to `store_root`, enforcing containment under `data`."""
    root_res = store_root.resolve()
    data_res = (root_res / "data").resolve()
    asset_res = asset.resolve()
    if not asset_res.is_relative_to(data_res):
        raise ValueError(f"Asset must reside under managed data directory: {asset}")
    _assert_no_symlinks(asset_res, data_res)
    return asset_res.relative_to(root_res).as_posix()


def database_schema_sha256(db_path: Path) -> tuple[int, str]:
    """Return `(user_version, schema_sha256)` from a strictly read-only SQLite store."""
    with connect(db_path, True) as db:
        ver = int(db.execute("PRAGMA user_version").fetchone()[0])
        schema = db.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
        ).fetchall()
    canonical = json.dumps([tuple(r) for r in schema], ensure_ascii=False)
    return ver, digest(canonical)


def preprocessing_fingerprint() -> str:
    """Compute canonical hash of normalization clean/chunk pipeline."""
    return digest(inspect.getsource(clean) + inspect.getsource(chunk))


class StagingBudgetTracker:
    """Enforces 512 MiB staging, 30 GiB managed ceiling, and 8 GiB physical free reserve."""

    def __init__(
        self,
        store_root: Path,
        staging_dir: Path,
        *,
        knowledge_cap_bytes: int = PATH_A_MAX_KNOWLEDGE_BYTES,
        workspace_cap_bytes: int = PATH_A_MAX_WORKSPACE_BYTES,
        managed_limit_bytes: int | None = None,
        reserve_bytes: int = PHYSICAL_RESERVE_BYTES,
    ) -> None:
        self.store_root = store_root.resolve()
        self.staging_dir = staging_dir.resolve()
        self.knowledge_cap_bytes = int(knowledge_cap_bytes)
        self.workspace_cap_bytes = int(workspace_cap_bytes)
        self.combined_cap_bytes = self.knowledge_cap_bytes + self.workspace_cap_bytes
        self.managed_limit_bytes = int(
            managed_limit_bytes if managed_limit_bytes is not None else Registry().limits["disk_bytes"]
        )
        self.reserve_bytes = int(reserve_bytes)
        self.baseline_managed_bytes = self.current_managed_bytes()
        self.peak_staged_bytes = 0
        self.measured_peak_staged_bytes = 0
        self.measured_peak_managed_bytes = self.baseline_managed_bytes
        self.peak_managed_bytes = self.baseline_managed_bytes
        self.min_physical_free_bytes = shutil.disk_usage(self.store_root).free
        self.checkpoints: list[dict[str, Any]] = []
        self.tracked_paths: set[Path] = {self.staging_dir}
        # A serialized writer owns these growth credits until exit. Crashes
        # release the kernel lease; retained files remain in the next baseline.
        self.reservation_checked = False

    def current_managed_bytes(self) -> int:
        return disk_bytes(self.store_root / "data") + disk_bytes(self.store_root / "models")

    def track(self, path: Path) -> None:
        self.tracked_paths.add(path.resolve())

    def staged_bytes(self) -> int:
        paths = sorted(self.tracked_paths, key=lambda p:len(p.parts))
        roots: list[Path] = []
        for path in paths:
            if not any(path.is_relative_to(parent) for parent in roots):
                roots.append(path)
        return sum(p.stat().st_size if p.is_file() else disk_bytes(p) for p in roots if p.exists())

    def check(self, anticipated_bytes: int = 0, *, phase: str = "checkpoint", knowledge_only_bytes: int | None = None) -> None:
        staged_now = self.staged_bytes()
        if not self.reservation_checked:
            anticipated_bytes = max(anticipated_bytes,self.combined_cap_bytes-staged_now)
        managed_now = self.current_managed_bytes()
        free_now = shutil.disk_usage(self.store_root).free
        self.measured_peak_staged_bytes = max(self.measured_peak_staged_bytes,staged_now)
        self.measured_peak_managed_bytes = max(self.measured_peak_managed_bytes,managed_now)
        self.peak_staged_bytes = max(self.peak_staged_bytes, staged_now + max(0, anticipated_bytes))
        self.peak_managed_bytes = max(self.peak_managed_bytes, managed_now + max(0, anticipated_bytes))
        self.min_physical_free_bytes = min(self.min_physical_free_bytes, free_now)
        self.checkpoints.append(
            {
                "phase": phase,
                "staged_bytes": staged_now,
                "anticipated_bytes": anticipated_bytes,
                "managed_bytes": managed_now,
                "physical_free_bytes": free_now,
            }
        )
        if knowledge_only_bytes is not None and knowledge_only_bytes > self.knowledge_cap_bytes:
            raise ResourceLimit(
                f"Knowledge asset size {knowledge_only_bytes} exceeds authorized knowledge cap ({self.knowledge_cap_bytes})"
            )
        if staged_now + max(0, anticipated_bytes) > self.combined_cap_bytes:
            raise ResourceLimit(
                f"Staging footprint {staged_now + max(0, anticipated_bytes)} exceeds combined cap ({self.combined_cap_bytes})"
            )
        if managed_now + max(0, anticipated_bytes) > self.managed_limit_bytes:
            raise ResourceLimit(
                f"Managed storage {managed_now + max(0, anticipated_bytes)} exceeds limit ({self.managed_limit_bytes})"
            )
        if free_now - max(0, anticipated_bytes) < self.reserve_bytes:
            raise ResourceLimit(
                f"Physical free space {free_now} minus {max(0, anticipated_bytes)} breaches 8 GiB reserve ({self.reserve_bytes})"
            )
        self.reservation_checked = True

    def summary(self) -> dict[str, Any]:
        return {
            "baseline_managed_bytes": self.baseline_managed_bytes,
            "managed_limit_bytes": self.managed_limit_bytes,
            "physical_reserve_bytes": self.reserve_bytes,
            "knowledge_cap_bytes": self.knowledge_cap_bytes,
            "workspace_cap_bytes": self.workspace_cap_bytes,
            "combined_staging_cap_bytes": self.combined_cap_bytes,
            "peak_staged_bytes": self.peak_staged_bytes,
            "peak_measurement_kind": "checked measured usage plus conservative reservations",
            "measured_peak_staged_bytes": self.measured_peak_staged_bytes,
            "measured_peak_managed_bytes": self.measured_peak_managed_bytes,
            "peak_managed_bytes": self.peak_managed_bytes,
            "min_physical_free_bytes": self.min_physical_free_bytes,
            "checkpoints": self.checkpoints,
        }


def build_knowledge_database(
    source_db_path: Path,
    dest_knowledge_path: Path,
    *,
    tracker: StagingBudgetTracker | None = None,
    max_bytes: int = PATH_A_MAX_KNOWLEDGE_BYTES,
    source_snapshot_only: bool = False,
    build_doc_graph: bool = True,
) -> dict[str, Any]:
    """Create a schema-v3 SQLite file containing full knowledge metadata, FTS, exclusions, provenance, and document graph."""
    if dest_knowledge_path.exists():
        raise FileExistsError(f"Destination knowledge DB already exists: {dest_knowledge_path}")
    counts: dict[str, int] = {}
    doc_graph_meta: dict[str, Any] = {"node_count": 0, "edge_count": 0}
    if tracker is not None:
        tracker.check(1024*1024, phase="before_knowledge_schema")
    with connect(source_db_path, True) as src, connect(dest_knowledge_path, False) as dst:
        dst.execute("PRAGMA cache_size=-65536")
        if tracker is not None:
            tracker.check(0, phase="knowledge_schema_initialized")
        src_doc_cols = {r[1] for r in src.execute("PRAGMA table_info(documents)")}
        if {"trust_tier", "document_version", "section_path", "vulnerability_category", "retrieved_at", "relations_json"}.issubset(
            src_doc_cols
        ):
            doc_select_sql = _KNOWLEDGE_DOC_SELECT_V3_SQL
        elif "trust_tier" in src_doc_cols:
            doc_select_sql = _KNOWLEDGE_DOC_SELECT_V2_SQL
        else:
            doc_select_sql = _KNOWLEDGE_DOC_SELECT_V1_SQL
        copy_plan = (*_KNOWLEDGE_COPY_PRE_SPECS, ("documents", doc_select_sql, _KNOWLEDGE_DOC_INSERT_SQL), *_KNOWLEDGE_COPY_POST_SPECS)
        for table_name, select_sql, insert_sql in copy_plan:
            cursor = src.execute(select_sql)
            copied = 0
            while batch := cursor.fetchmany(500):
                if tracker is not None:
                    estimated = sum(len(json.dumps(tuple(r),ensure_ascii=False).encode()) for r in batch)*8 + len(batch)*4096 + 1048576
                    tracker.check(estimated,phase=f"before_knowledge_copy_{table_name}")
                dst.executemany(insert_sql, (tuple(r) for r in batch))
                copied += len(batch)
                if tracker is not None:
                    tracker.check(0, phase=f"knowledge_copy_{table_name}")
            counts[table_name] = copied
        if build_doc_graph:
            doc_graph_meta = build_document_graph(dst, preserve_created_from=source_db_path, resource_check=(lambda n: tracker.check(n,phase="knowledge_graph_write")) if tracker else None)
            if tracker is not None:
                tracker.check(0, phase="knowledge_document_graph")
        if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Staged knowledge database failed PRAGMA integrity_check")
        if dst.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Staged knowledge database failed PRAGMA foreign_key_check")
        # Ensure rollback journal is committed and truncated inside transaction before size check.
    size_bytes = dest_knowledge_path.stat().st_size
    if size_bytes > max_bytes:
        raise ResourceLimit(f"Knowledge DB size {size_bytes} exceeds cap {max_bytes}")
    if tracker is not None:
        tracker.check(0, phase="knowledge_db_finalized", knowledge_only_bytes=size_bytes)
    schema_ver, schema_sha = database_schema_sha256(dest_knowledge_path)
    return {
        "bytes": size_bytes,
        "sha256": file_digest(dest_knowledge_path),
        "schema_version": schema_ver,
        "schema_sha256": schema_sha,
        "counts": counts,
        "doc_graph": doc_graph_meta,
    }


def _extract_snapshot_sets(structured_db: Path, knowledge_db: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Inspect active ready snapshots from both stores cleanly and derive canonical union metadata."""
    snap_sql = "SELECT id,source_id,revision,sha256,kind FROM snapshots WHERE active=1 AND status='ready' ORDER BY id"
    with connect(structured_db, True) as sdb:
        s_rows = [dict(r) for r in sdb.execute(snap_sql)]
    with connect(knowledge_db, True) as kdb:
        k_rows = [dict(r) for r in kdb.execute(snap_sql)]
        doc_source_ids = {
            r[0]
            for r in kdb.execute(
                "SELECT DISTINCT s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
            )
        }
    s_by_id = {r["id"]: r for r in s_rows}
    for row in k_rows:
        prior = s_by_id.get(row["id"])
        if prior is not None and (prior["source_id"], prior["revision"], prior["sha256"]) != (
            row["source_id"],
            row["revision"],
            row["sha256"],
        ):
            raise ValueError(f"Cross-store snapshot identity collision for {row['id']}")

    k_by_src = {r["source_id"]: r for r in k_rows}
    s_by_src = {r["source_id"]: r for r in s_rows}
    merged: list[dict[str, Any]] = []
    for source_id in sorted(set(s_by_src) | set(k_by_src)):
        if source_id in k_by_src and (source_id in doc_source_ids or source_id in KNOWLEDGE_SOURCE_IDS or source_id not in s_by_src):
            merged.append(k_by_src[source_id])
        else:
            merged.append(s_by_src[source_id])
    merged.sort(key=lambda row: row["id"])

    manifest_meta = {
        "snapshot_set_id": digest(str(merged)),
        "structured_snapshot_ids": sorted(s_by_id),
        "knowledge_snapshot_ids": sorted(r["id"] for r in k_rows),
        "knowledge_document_sources": sorted(doc_source_ids),
    }
    return merged, manifest_meta


def _core_descriptor_digest(manifest: dict[str, Any]) -> str:
    payload = {k: v for k, v in manifest.items() if k != "content_hashes"}
    return digest(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def build_v2_descriptor(
    *,
    store_root: Path,
    directory: Path,
    structured_db: Path,
    knowledge_db: Path,
    graph_db: Path,
    structured_role: str,
    graph_role: str,
    encoder_metadata: dict[str, Any],
    backend: str,
    dimensions: int,
    mapping: list[dict[str, str]],
    exclusions: int,
    graph: dict[str, Any],
    parent_generation: str | None = None,
    recovery: dict[str, Any] | None = None,
    publication_state: str = "staged",
    source_generation_for_structured: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble and content-hash a complete Production Generation Descriptor V2."""
    gen_name = validate_generation_name(directory.name)
    if publication_state not in VALID_PUBLICATION_STATES:
        raise ValueError(f"Invalid publication_state: {publication_state}")
    struct_ver, struct_schema_sha = database_schema_sha256(structured_db)
    know_ver, know_schema_sha = database_schema_sha256(knowledge_db)
    graph_ver, graph_schema_sha = (
        (struct_ver, struct_schema_sha) if graph_db.resolve() == structured_db.resolve() else database_schema_sha256(graph_db)
    )
    struct_sha = file_digest(structured_db)
    know_sha = file_digest(knowledge_db)
    graph_sha = struct_sha if graph_db.resolve() == structured_db.resolve() else file_digest(graph_db)
    snapshots, snap_manifest = _extract_snapshot_sets(structured_db, knowledge_db)

    local_files: dict[str, str] = {}
    for p in sorted(directory.iterdir()):
        if p.is_file() and p.name != "manifest.json":
            local_files[p.name] = file_digest(p)
    if "vectors.npy" not in local_files or knowledge_db.name not in local_files:
        raise ValueError("Generation directory missing required knowledge/vector artifacts")
    if backend == "faiss" and "index.faiss" not in local_files:
        raise ValueError("Generation directory missing required index.faiss artifact")

    model_fp = digest(json.dumps(encoder_metadata, sort_keys=True))
    prep_fp = preprocessing_fingerprint()
    namespace = f"neuropwn:gen:{gen_name}:snaps:{snap_manifest['snapshot_set_id'][:16]}"
    descriptor: dict[str, Any] = {
        "producer_implementation_sha256": implementation_digest(),
        "format": DESCRIPTOR_FORMAT_V2,
        "generation": gen_name,
        "created_at": utcnow(),
        "publication_state": publication_state,
        "citation_namespace": namespace,
        "parent_generation": parent_generation,
        "recovery": recovery
        or {
            "predecessor_generation": parent_generation,
            "rollback_eligible": bool(parent_generation),
            "preserve_historical_generations": True,
        },
        "stores": {
            "structured": {
                "path": relative_asset_path(store_root, structured_db),
                "sha256": struct_sha,
                "bytes": structured_db.stat().st_size,
                "schema_version": struct_ver,
                "schema_sha256": struct_schema_sha,
                "role": structured_role,
                "source_generation": source_generation_for_structured,
                "readonly_required": True,
            },
            "knowledge": {
                "path": relative_asset_path(store_root, knowledge_db),
                "sha256": know_sha,
                "bytes": knowledge_db.stat().st_size,
                "schema_version": know_ver,
                "schema_sha256": know_schema_sha,
                "role": "generation_knowledge",
                "readonly_required": True,
            },
            "graph": {
                "path": relative_asset_path(store_root, graph_db),
                "sha256": graph_sha,
                "bytes": graph_db.stat().st_size,
                "schema_version": graph_ver,
                "schema_sha256": graph_schema_sha,
                "role": graph_role,
                "readonly_required": True,
            },
        },
        "schema_versions": {
            "structured": struct_ver,
            "knowledge": know_ver,
            "graph": graph_ver,
        },
        "encoder": encoder_metadata,
        "model_fingerprint": model_fp,
        "preprocessing_fingerprint": prep_fp,
        "preprocessing_sha256": prep_fp,
        "backend": backend,
        "dimensions": dimensions,
        "count": len(mapping),
        "exclusions": exclusions,
        "snapshots": snapshots,
        "snapshot_manifest": snap_manifest,
        "graph": graph,
        "files": local_files,
        "mapping": mapping,
        **(extra or {}),
    }
    descriptor["content_hashes"] = {
        "structured_db_sha256": struct_sha,
        "knowledge_db_sha256": know_sha,
        "graph_db_sha256": graph_sha,
        "vectors_sha256": local_files["vectors.npy"],
        "faiss_sha256": local_files.get("index.faiss"),
        "model_fingerprint": model_fp,
        "preprocessing_fingerprint": prep_fp,
        "snapshot_set_id": snap_manifest["snapshot_set_id"],
        "descriptor_core_sha256": _core_descriptor_digest(descriptor),
    }
    return descriptor


def validate_v2_descriptor(
    directory: Path,
    manifest: dict[str, Any],
    encoder: Any,
    *,
    store_root: Path | None = None,
) -> GenerationStores:
    """Strictly validate Descriptor V2 schema, containment, hashes, snapshots, and graph invariants."""
    if not _REQUIRED_V2_KEYS.issubset(manifest):
        missing = sorted(_REQUIRED_V2_KEYS - set(manifest))
        raise ValueError(f"Incomplete V2 descriptor; missing fields: {missing}")
    if manifest["format"] != DESCRIPTOR_FORMAT_V2:
        raise ValueError("Invalid V2 descriptor format version")
    gen_name = validate_generation_name(manifest["generation"])
    if gen_name != directory.name:
        raise ValueError("Generation name mismatches directory")
    pub_state = manifest["publication_state"]
    if pub_state not in VALID_PUBLICATION_STATES:
        raise ValueError("Invalid V2 descriptor publication_state")

    expected_model_fp = digest(json.dumps(encoder.metadata, sort_keys=True))
    if manifest["encoder"] != encoder.metadata or manifest["dimensions"] != encoder.dimensions:
        raise ValueError("Index/model metadata mismatch; rebuild required")
    if manifest["model_fingerprint"] != expected_model_fp:
        raise ValueError("Model fingerprint mismatch in V2 descriptor")

    content_hashes = manifest.get("content_hashes")
    if not isinstance(content_hashes, dict) or content_hashes.get("descriptor_core_sha256") != _core_descriptor_digest(manifest):
        raise ValueError("V2 descriptor tamper detected: descriptor_core_sha256 mismatch")

    root = resolve_store_root(directory, store_root)
    files = manifest["files"]
    if not isinstance(files, dict) or "vectors.npy" not in files:
        raise ValueError("Invalid V2 files inventory")
    for name, expected_hash in files.items():
        local_asset = resolve_contained_asset(root, name, under_dir=directory, forbid_writer_db=False)
        if local_asset.parent != directory.resolve() or file_digest(local_asset) != expected_hash:
            raise ValueError("Index artifact hash mismatch")

    stores_meta = manifest["stores"]
    if not isinstance(stores_meta, dict) or not {"structured", "knowledge", "graph"}.issubset(stores_meta):
        raise ValueError("V2 descriptor missing store bindings")

    structured_meta = stores_meta["structured"]
    knowledge_meta = stores_meta["knowledge"]
    graph_meta = stores_meta["graph"]

    structured_db = resolve_contained_asset(root, structured_meta["path"], forbid_writer_db=True)
    knowledge_db = resolve_contained_asset(root, knowledge_meta["path"], forbid_writer_db=True)
    graph_db = resolve_contained_asset(root, graph_meta["path"], forbid_writer_db=True)
    if not knowledge_db.is_relative_to(directory.resolve()):
        raise ValueError("Knowledge database must stay strictly contained inside its generation directory")

    verified_db_cache: dict[Path, tuple[int, str, int, str]] = {}
    for role_name, path, meta, expected_content_key in (
        ("structured", structured_db, structured_meta, "structured_db_sha256"),
        ("knowledge", knowledge_db, knowledge_meta, "knowledge_db_sha256"),
        ("graph", graph_db, graph_meta, "graph_db_sha256"),
    ):
        cached_info = verified_db_cache.get(path)
        if cached_info is None:
            size_now = path.stat().st_size
            actual_sha = file_digest(path)
            ver, schema_sha = database_schema_sha256(path)
            cached_info = (size_now, actual_sha, ver, schema_sha)
            verified_db_cache[path] = cached_info
        else:
            size_now, actual_sha, ver, schema_sha = cached_info
        if size_now != meta.get("bytes"):
            raise ValueError(f"V2 {role_name} store byte size mismatch")
        if actual_sha != meta.get("sha256") or content_hashes.get(expected_content_key) != actual_sha:
            raise ValueError(f"V2 {role_name} store hash mismatch")
        if ver != meta.get("schema_version") or schema_sha != meta.get("schema_sha256"):
            raise ValueError(f"V2 {role_name} store schema mismatch")
        if manifest["schema_versions"].get(role_name) != ver:
            raise ValueError(f"V2 schema_versions[{role_name}] mismatch")

    if content_hashes.get("vectors_sha256") != files.get("vectors.npy"):
        raise ValueError("V2 vectors_sha256 mismatch")
    if manifest["backend"] == "faiss" and content_hashes.get("faiss_sha256") != files.get("index.faiss"):
        raise ValueError("V2 faiss_sha256 mismatch")

    # Verify cross-store snapshots & knowledge-document active lineage.
    snap_sql = "SELECT id,source_id,revision,sha256,kind FROM snapshots WHERE active=1 AND status='ready' ORDER BY id"
    with connect(structured_db, True) as sdb:
        s_rows = [dict(r) for r in sdb.execute(snap_sql)]
    with connect(knowledge_db, True) as kdb:
        k_rows = [dict(r) for r in kdb.execute(snap_sql)]
        k_doc_sources = {
            r[0]
            for r in kdb.execute(
                "SELECT DISTINCT s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
            )
        }
        orphan_docs = kdb.execute(
            "SELECT count(*) FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status!='ready'"
        ).fetchone()[0]
        if orphan_docs:
            raise ValueError("Knowledge DB has active chunks referencing unready snapshots")

    snap_manifest = manifest["snapshot_manifest"]
    if sorted(r["id"] for r in s_rows) != snap_manifest.get("structured_snapshot_ids"):
        raise ValueError("Cross-store structured snapshot mismatch")
    if sorted(r["id"] for r in k_rows) != snap_manifest.get("knowledge_snapshot_ids"):
        raise ValueError("Cross-store knowledge snapshot mismatch")

    s_by_id = {r["id"]: r for r in s_rows}
    for row in k_rows:
        prior = s_by_id.get(row["id"])
        if prior is not None and (prior["source_id"], prior["revision"], prior["sha256"]) != (
            row["source_id"],
            row["revision"],
            row["sha256"],
        ):
            raise ValueError("Cross-store snapshot revision/hash conflict")

    # Structured-only sources present in both snapshots dicts must match the structured store.
    s_by_src = {r["source_id"]: r for r in s_rows}
    k_by_src = {r["source_id"]: r for r in k_rows}
    for source_id, k_snap in k_by_src.items():
        if source_id not in KNOWLEDGE_SOURCE_IDS and source_id not in k_doc_sources and source_id in s_by_src:
            if k_snap["id"] != s_by_src[source_id]["id"]:
                raise ValueError(f"Structured source snapshot mismatch in knowledge DB for {source_id}")

    expected_merged = []
    for source_id in sorted(set(s_by_src) | set(k_by_src)):
        if source_id in k_by_src and (source_id in k_doc_sources or source_id in KNOWLEDGE_SOURCE_IDS or source_id not in s_by_src):
            expected_merged.append(k_by_src[source_id])
        else:
            expected_merged.append(s_by_src[source_id])
    expected_merged.sort(key=lambda r: r["id"])
    if expected_merged != manifest["snapshots"] or digest(str(expected_merged)) != snap_manifest.get("snapshot_set_id"):
        raise ValueError("Descriptor active snapshot manifest mismatch")

    # Verify graph DB population matches declared counts (plus knowledge doc-graph overlay when enabled).
    with connect(graph_db, True) as gdb:
        node_count = gdb.execute("SELECT count(*) FROM graph_nodes").fetchone()[0]
        edge_count = gdb.execute("SELECT count(*) FROM graph_edges").fetchone()[0]
    declared_graph = manifest["graph"]
    if not isinstance(declared_graph, dict) or node_count != declared_graph.get("node_count") or edge_count != declared_graph.get("edge_count"):
        raise ValueError("Graph store identity/count mismatch")
    if declared_graph.get("document_graph_in_knowledge_db"):
        doc_graph_decl = declared_graph.get("document_graph")
        if not isinstance(doc_graph_decl, dict):
            raise ValueError("Missing document_graph overlay metadata in V2 descriptor")
        with connect(knowledge_db, True) as kdb:
            doc_graph_check = verify_graph_integrity(kdb)
        if not doc_graph_check.get("valid"):
            raise ValueError("Knowledge DB document graph failed integrity check")
        if (
            doc_graph_check["node_count"] != doc_graph_decl.get("node_count")
            or doc_graph_check["edge_count"] != doc_graph_decl.get("edge_count")
        ):
            raise ValueError("Knowledge DB document graph count mismatch")

    vectors_path = (directory / "vectors.npy").resolve()
    faiss_path = (directory / "index.faiss").resolve() if manifest["backend"] == "faiss" else None
    return GenerationStores(
        format=DESCRIPTOR_FORMAT_V2,
        generation=gen_name,
        directory=directory.resolve(),
        store_root=root,
        structured_db=structured_db,
        knowledge_db=knowledge_db,
        graph_db=graph_db,
        vectors_path=vectors_path,
        faiss_path=faiss_path,
        manifest_path=(directory / "manifest.json").resolve(),
        citation_namespace=str(manifest["citation_namespace"]),
        structured_role=str(structured_meta.get("role", "immutable_structured")),
        graph_role=str(graph_meta.get("role", "shared_with_structured")),
        publication_state=str(pub_state),
    )


def read_generation_pointer(root: Path, *, pointer_file: str = "active.json") -> tuple[Path, dict[str, Any], dict[str, Any]]:
    """Read and integrity-verify a generation pointer (`active.json` or staged pointer)."""
    if Path(pointer_file).name != pointer_file or not pointer_file.endswith(".json"):
        raise ValueError("Invalid generation pointer filename")
    pointer_path = root / "data/indexes" / pointer_file
    if pointer_path.is_symlink():
        raise ValueError("Symbolic link pointer forbidden")
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    gen_name = validate_generation_name(pointer.get("generation"))
    directory = root / "data/indexes" / gen_name
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Generation directory missing or invalid")
    manifest_path = directory / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Generation manifest missing")
    manifest_bytes = manifest_path.read_bytes()
    if digest(manifest_bytes) != pointer.get("manifest_hash"):
        raise ValueError("Active manifest mismatch")
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    if "format" in pointer and pointer["format"] != manifest.get("format"):
        raise ValueError("Pointer format disagrees with manifest format")
    return directory, pointer, manifest


def resolve_active_database_paths(root: Path, *, pointer_file: str = "active.json") -> dict[str, Any]:
    """Resolve read-only DB paths for CLI commands supporting both V1 and V2 active generations."""
    pointer_path = root / "data/indexes" / pointer_file
    if pointer_path.is_file():
        directory, _, manifest = read_generation_pointer(root, pointer_file=pointer_file)
        fmt = manifest.get("format")
        if fmt == DESCRIPTOR_FORMAT_V1:
            meta = directory / "metadata.sqlite"
            return {
                "format": DESCRIPTOR_FORMAT_V1,
                "generation": directory.name,
                "structured_db": meta,
                "knowledge_db": meta,
                "graph_db": meta,
                "manifest": manifest,
                "citation_namespace": f"neuropwn:v1:{directory.name}",
            }
        if fmt == DESCRIPTOR_FORMAT_V2:
            stores = manifest["stores"]
            return {
                "format": DESCRIPTOR_FORMAT_V2,
                "generation": directory.name,
                "structured_db": resolve_contained_asset(root, stores["structured"]["path"], forbid_writer_db=True),
                "knowledge_db": resolve_contained_asset(root, stores["knowledge"]["path"], forbid_writer_db=True),
                "graph_db": resolve_contained_asset(root, stores["graph"]["path"], forbid_writer_db=True),
                "manifest": manifest,
                "citation_namespace": manifest.get("citation_namespace"),
            }
        raise ValueError(f"Unsupported generation format: {fmt}")
    fallback = root / "data/databases/intelligence.sqlite"
    return {
        "format": 0,
        "generation": "unindexed",
        "structured_db": fallback,
        "knowledge_db": fallback,
        "graph_db": fallback,
        "manifest": None,
        "citation_namespace": None,
    }


def _open_generation_index(directory: Path, encoder: Any, root: Path):
    from ..retrieval.index import Index

    idx = Index(directory, encoder, store_root=root)
    idx.close()


def _iter_pointer_payloads(root: Path) -> list[dict[str, Any]]:
    indexes_dir = root / "data/indexes"
    if not indexes_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(indexes_dir.glob("*.json")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            payload = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(payload, dict):
            out.append(payload)
    return out


def _is_generation_referenced_elsewhere(root: Path, gen_name: str, *, extra_pinned: set[str] | None = None) -> bool:
    if extra_pinned and gen_name in extra_pinned:
        return True
    return reference_state(root, generation=gen_name) != ReferenceState.UNREFERENCED


def _is_structured_object_referenced(root: Path, struct_path: Path, *, ignore_generation: str | None = None) -> bool:
    return reference_state(root, asset=struct_path, ignore_generation=ignore_generation) != ReferenceState.UNREFERENCED


def cleanup_owned_path(root: Path, target: Path, *, directory: bool = True) -> dict[str, Any]:
    original = sys.exception()
    resolved = target.resolve()
    if target.is_symlink() or not resolved.is_relative_to((root/'data').resolve()):
        return {'path':str(target),'state':'retained','reason':'unsafe cleanup path'}
    try:
        if directory:
            shutil.rmtree(target)
        else:
            target.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        message = f'Owned cleanup failed for {target}: {type(exc).__name__}: {exc}'
        if original is not None and original is not exc:
            original.add_note(message)
        warnings.warn(message, RuntimeWarning, stacklevel=2)
        return {'path':str(target),'state':'failed','error':f'{type(exc).__name__}: {exc}'}
    return {'path':str(target),'state':'removed' if not target.exists() else 'failed'}


@serialized_writer
def cleanup_failed_artifacts(root: Path, *, target_dir: Path | None = None,
        created_struct_obj: Path | None = None, pinned_generations: set[str] | None = None) -> dict[str, Any]:
    outcomes: list[dict[str, Any]] = []
    if target_dir is not None and (target_dir.resolve().parent!=(root/'data/indexes').resolve()
            or not _GEN_NAME_RE.fullmatch(target_dir.name)):
        outcomes.append({'path':str(target_dir),'state':'retained','reason':'not an owned generation path'})
        target_dir=None
    if created_struct_obj is not None and created_struct_obj.resolve().parent!=(root/'data/storage/structured').resolve():
        outcomes.append({'path':str(created_struct_obj),'state':'retained','reason':'not an owned structured object path'})
        created_struct_obj=None
    if target_dir is not None and target_dir.exists():
        state = reference_state(root, generation=target_dir.name)
        if pinned_generations and target_dir.name in pinned_generations:
            state = ReferenceState.REFERENCED
        if state != ReferenceState.UNREFERENCED:
            outcomes.append({'path':str(target_dir),'state':'retained','reason':state.value})
        else:
            try:
                with generation_pin(root, target_dir.name, exclusive=True, timeout=0):
                    outcomes.append(cleanup_owned_path(root,target_dir))
            except TimeoutError:
                outcomes.append({'path':str(target_dir),'state':'retained','reason':'reader pin'})
    if created_struct_obj is not None and created_struct_obj.exists():
        state = reference_state(root, asset=created_struct_obj)
        if state != ReferenceState.UNREFERENCED:
            outcomes.append({'path':str(created_struct_obj),'state':'retained','reason':state.value})
        else:
            try:
                with object_pin(root,created_struct_obj,exclusive=True,timeout=0):
                    outcomes.append(cleanup_owned_path(root,created_struct_obj,directory=False))
            except TimeoutError:
                outcomes.append({'path':str(created_struct_obj),'state':'retained','reason':'reader pin'})
    return {'outcomes':outcomes,'removed':[r['path'] for r in outcomes if r['state']=='removed'],
            'retained':[r for r in outcomes if r['state']=='retained'],
            'failed':[r for r in outcomes if r['state']=='failed']}


def resolve_writer_state(root: Path, *, pointer_file: str = "active.json") -> dict[str, Any]:
    """Inspect active descriptor format, generation stores, and root writer DB availability."""
    pointer_path = root / "data/indexes" / pointer_file
    root_db = root / "data/databases/intelligence.sqlite"
    root_db_exists = root_db.is_file()
    if not pointer_path.is_file():
        return {
            "pointer_exists": False,
            "active_format": None,
            "active_generation": None,
            "stores": None,
            "root_db": root_db,
            "root_db_exists": root_db_exists,
            "root_retired": False,
        }
    directory, _, manifest = read_generation_pointer(root, pointer_file=pointer_file)
    fmt = int(manifest.get("format", 0))
    resolved = resolve_active_database_paths(root, pointer_file=pointer_file)
    return {
        "pointer_exists": True,
        "active_format": fmt,
        "active_generation": directory.name,
        "manifest": manifest,
        "resolved": resolved,
        "root_db": root_db,
        "root_db_exists": root_db_exists,
        "root_retired": bool(fmt == DESCRIPTOR_FORMAT_V2 and not root_db_exists),
    }


@serialized_writer
def stage_v2_adoption(
    root: Path,
    *,
    source_generation: str | None = None,
    encoder: Any = None,
    publication_state: str = "staged",
    activate: bool = False,
    pointer_file: str = "active.json",
    knowledge_cap_bytes: int = PATH_A_MAX_KNOWLEDGE_BYTES,
    workspace_cap_bytes: int = PATH_A_MAX_WORKSPACE_BYTES,
    fail_at: str | None = None,
) -> dict[str, Any]:
    """Build a bounded V2 split generation adopting an immutable generation's structured+graph DB without copying it."""
    if source_generation is None:
        src_dir, src_ptr, src_manifest = read_generation_pointer(root, pointer_file="active.json")
        source_generation = src_dir.name
        source_ptr_hash = src_ptr["manifest_hash"]
    else:
        source_generation = validate_generation_name(source_generation)
        src_dir = root / "data/indexes" / source_generation
        src_manifest = json.loads((src_dir / "manifest.json").read_text(encoding="utf-8"))
        source_ptr_hash = file_digest(src_dir / "manifest.json")

    if src_manifest.get("format") not in (DESCRIPTOR_FORMAT_V1, DESCRIPTOR_FORMAT_V2):
        raise ValueError("Source generation manifest format unsupported")

    # Verify all existing source assets before adopting read-only.
    for name, expected in src_manifest["files"].items():
        if Path(name).name != name or file_digest(src_dir / name) != expected:
            raise ValueError(f"Source generation asset integrity failed: {name}")
    if src_manifest["format"] == DESCRIPTOR_FORMAT_V1:
        adopted_structured = (src_dir / "metadata.sqlite").resolve()
        adopted_graph = adopted_structured
        adopted_vectors_src = (src_dir / "vectors.npy").resolve()
        adopted_faiss_src = (src_dir / "index.faiss").resolve() if src_manifest["backend"] == "faiss" else None
        graph_role = "shared_with_structured"
    else:
        stores_meta = src_manifest["stores"]
        adopted_structured = resolve_contained_asset(root, stores_meta["structured"]["path"], forbid_writer_db=True)
        adopted_graph = resolve_contained_asset(root, stores_meta["graph"]["path"], forbid_writer_db=True)
        adopted_vectors_src = (src_dir / "vectors.npy").resolve()
        adopted_faiss_src = (src_dir / "index.faiss").resolve() if src_manifest["backend"] == "faiss" else None
        graph_role = str(stores_meta["graph"].get("role", "shared_with_structured"))

    new_gen = "generation-" + uuid.uuid4().hex
    staging_root = root / "data/indexes/.staging"
    staging_work = staging_root / f"stage-{new_gen}"
    staged_gen_dir = staging_work / new_gen
    staged_gen_dir.mkdir(parents=True, exist_ok=True)
    tracker = StagingBudgetTracker(
        root,
        staging_work,
        knowledge_cap_bytes=knowledge_cap_bytes,
        workspace_cap_bytes=workspace_cap_bytes,
    )
    target_dir = root / "data/indexes" / new_gen
    promoted = False
    pointer_swapped = False
    completed = False
    try:
        tracker.check(0, phase="staging_started")
        if fail_at == "cap_exceeded":
            raise ResourceLimit("Synthetic staging cap breach before write")

        # 1. Build lightweight knowledge.sqlite with full document metadata and doc-graph overlay.
        know_src = adopted_structured if src_manifest["format"] == DESCRIPTOR_FORMAT_V1 else resolve_contained_asset(
            root, src_manifest["stores"]["knowledge"]["path"], forbid_writer_db=True
        )
        know_info = build_knowledge_database(
            know_src,
            staged_gen_dir / "knowledge.sqlite",
            tracker=tracker,
            max_bytes=knowledge_cap_bytes,
        )

        # 2. Copy only lightweight vector & FAISS index files (never the 11 GB structured SQLite).
        vec_size = adopted_vectors_src.stat().st_size
        faiss_size = adopted_faiss_src.stat().st_size if adopted_faiss_src is not None else 0
        tracker.check(vec_size + faiss_size, phase="before_vector_copy", knowledge_only_bytes=know_info["bytes"] + vec_size + faiss_size)
        shutil.copyfile(adopted_vectors_src, staged_gen_dir / "vectors.npy")
        if file_digest(staged_gen_dir / "vectors.npy") != file_digest(adopted_vectors_src):
            raise ValueError("Staged vectors.npy digest mismatch")
        if adopted_faiss_src is not None:
            shutil.copyfile(adopted_faiss_src, staged_gen_dir / "index.faiss")
            if file_digest(staged_gen_dir / "index.faiss") != file_digest(adopted_faiss_src):
                raise ValueError("Staged index.faiss digest mismatch")
        tracker.check(0, phase="vectors_and_faiss_copied", knowledge_only_bytes=disk_bytes(staged_gen_dir))

        if fail_at == "before_manifest":
            raise OSError("Synthetic interruption before V2 manifest publication")

        # 3. Build Descriptor V2 inside staging_dir; promote atomically after verifying.
        with connect(adopted_graph, True) as gdb:
            # Match the bounded V1 maintenance cache for millions of FK and
            # provenance lookups. This connection remains strictly read-only.
            gdb.execute("PRAGMA cache_size=-262144")
            graph_meta = verify_graph_integrity(gdb)
            if not graph_meta["valid"]:
                raise ValueError("Adopted graph failed integrity verification")
        graph_meta = {
            **graph_meta,
            "ownership": "split_structured_plus_document_overlay",
            "document_graph_in_knowledge_db": True,
            "document_graph": know_info["doc_graph"],
        }

        temp_knowledge_link_target = target_dir / "knowledge.sqlite"
        descriptor = _build_descriptor_for_staged_dir(
            store_root=root,
            staged_dir=staged_gen_dir,
            final_dir=target_dir,
            structured_db=adopted_structured,
            knowledge_db=staged_gen_dir / "knowledge.sqlite",
            final_knowledge_db=temp_knowledge_link_target,
            graph_db=adopted_graph,
            structured_role="adopted_immutable_v1" if src_manifest["format"] == DESCRIPTOR_FORMAT_V1 else "adopted_immutable_v2",
            graph_role=graph_role,
            encoder_metadata=src_manifest["encoder"],
            backend=src_manifest["backend"],
            dimensions=src_manifest["dimensions"],
            mapping=src_manifest["mapping"],
            exclusions=know_info["counts"]["exclusions"],
            graph=graph_meta,
            parent_generation=source_generation,
            recovery={
                "predecessor_generation": source_generation,
                "predecessor_manifest_hash": source_ptr_hash,
                "rollback_eligible": True,
                "strategy": "path_a_adopted_immutable",
            },
            publication_state=publication_state,
            source_generation_for_structured=source_generation,
        )
        manifest_path = staged_gen_dir / "manifest.json"
        tracker.check(len(json.dumps(descriptor).encode())*2+1048576,phase="before_descriptor_write")
        atomic_json(manifest_path, descriptor)
        manifest_sha = file_digest(manifest_path)
        tracker.check(0, phase="descriptor_written", knowledge_only_bytes=disk_bytes(staged_gen_dir))

        if fail_at == "before_promote":
            raise OSError("Synthetic interruption before atomic directory promotion")
        tracker.check(0,phase="before_promotion")
        os.replace(staged_gen_dir, target_dir)
        tracker.track(target_dir)
        promoted = True

        if fail_at == "after_promote":
            raise OSError("Synthetic interruption right after promotion before validation/pointer")
        if encoder is not None:
            _open_generation_index(target_dir, encoder, root)

        if activate:
            if fail_at == "before_pointer":
                raise OSError("Synthetic interruption before activation pointer replacement")
            tracker.check(0,phase="before_pointer_publication")
            activate_generation(root, target_dir.name, encoder=encoder, pointer_file=pointer_file)
            pointer_swapped = True
            if fail_at == "after_pointer":
                raise OSError("Synthetic interruption after activation pointer replacement")

        completed = True
        return {
            "generation": target_dir.name,
            "directory": target_dir.relative_to(root).as_posix(),
            "manifest_hash": manifest_sha,
            "format": DESCRIPTOR_FORMAT_V2,
            "activated": bool(activate),
            "parent_generation": source_generation,
            "structured_db": relative_asset_path(root, adopted_structured),
            "knowledge_db": relative_asset_path(root, target_dir / "knowledge.sqlite"),
            "graph_db": relative_asset_path(root, adopted_graph),
            "knowledge_bytes": know_info["bytes"],
            "generation_dir_bytes": disk_bytes(target_dir),
            "knowledge_counts": know_info["counts"],
            "staging_budget": tracker.summary(),
        }
    finally:
        if not completed and promoted and not pointer_swapped:
            cleanup_failed_artifacts(root, target_dir=target_dir)
        cleanup_owned_path(root, staging_work)
        if staging_root.exists() and not any(staging_root.iterdir()):
            staging_root.rmdir()


def _build_descriptor_for_staged_dir(
    *,
    store_root: Path,
    staged_dir: Path,
    final_dir: Path,
    structured_db: Path,
    knowledge_db: Path,
    final_knowledge_db: Path,
    graph_db: Path,
    structured_role: str,
    graph_role: str,
    encoder_metadata: dict[str, Any],
    backend: str,
    dimensions: int,
    mapping: list[dict[str, str]],
    exclusions: int,
    graph: dict[str, Any],
    parent_generation: str | None,
    recovery: dict[str, Any],
    publication_state: str,
    source_generation_for_structured: str | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble V2 descriptor using staged asset digests while emitting final relative paths."""
    desc = build_v2_descriptor(
        store_root=store_root,
        directory=staged_dir,
        structured_db=structured_db,
        knowledge_db=knowledge_db,
        graph_db=graph_db,
        structured_role=structured_role,
        graph_role=graph_role,
        encoder_metadata=encoder_metadata,
        backend=backend,
        dimensions=dimensions,
        mapping=mapping,
        exclusions=exclusions,
        graph=graph,
        parent_generation=parent_generation,
        recovery=recovery,
        publication_state=publication_state,
        source_generation_for_structured=source_generation_for_structured,
        extra=extra,
    )
    desc["generation"] = validate_generation_name(final_dir.name)
    desc["citation_namespace"] = (
        f"neuropwn:gen:{desc['generation']}:snaps:{desc['snapshot_manifest']['snapshot_set_id'][:16]}"
    )
    final_know_rel = (final_dir.resolve().relative_to(store_root.resolve()) / "knowledge.sqlite").as_posix()
    desc["stores"]["knowledge"]["path"] = final_know_rel
    if graph_db.resolve() == knowledge_db.resolve():
        desc["stores"]["graph"]["path"] = final_know_rel
    desc["content_hashes"]["descriptor_core_sha256"] = _core_descriptor_digest(desc)
    return desc


@serialized_writer
def activate_generation(
    root: Path,
    generation: str,
    encoder: Any = None,
    *,
    pointer_file: str = "active.json",
    fail_at: str | None = None,
) -> dict[str, Any]:
    """Validate an existing V1 or V2 generation completely, then atomically swap the pointer."""
    gen_name = validate_generation_name(generation)
    if Path(pointer_file).name != pointer_file or not pointer_file.endswith(".json"):
        raise ValueError("Invalid pointer filename")
    target_dir = root / "data/indexes" / gen_name
    if target_dir.is_symlink() or not target_dir.is_dir():
        raise ValueError(f"Target generation directory missing: {gen_name}")
    manifest_path = target_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError(f"Target generation manifest missing: {gen_name}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    fmt = manifest.get("format")
    if encoder is None:
        from types import SimpleNamespace
        encoder = SimpleNamespace(metadata=manifest['encoder'], dimensions=manifest['dimensions'])
    _open_generation_index(target_dir, encoder, root)
    require_expected_parent(root, pointer_file)

    pointer_path = root / "data/indexes" / pointer_file
    previous = json.loads(pointer_path.read_text(encoding="utf-8")) if pointer_path.is_file() else None
    new_pointer: dict[str, Any] = {
        "generation": gen_name,
        "manifest_hash": file_digest(manifest_path),
        "format": fmt,
        "activated_at": utcnow(),
    }
    if previous is not None:
        new_pointer["previous_generation"] = previous.get("generation")
        new_pointer["previous_manifest_hash"] = previous.get("manifest_hash")
    if fail_at == "before_pointer":
        raise OSError("Synthetic failure before atomic pointer write")
    Budget(root,0,int(Registry().limits['disk_bytes']),reserve_bytes=PHYSICAL_RESERVE_BYTES).check_disk(1048576)
    require_expected_parent(root, pointer_file)
    atomic_json(pointer_path, new_pointer)
    record_published_parent(root, pointer_file)
    if fail_at == "after_pointer":
        raise OSError("Synthetic failure after atomic pointer write")
    return new_pointer


def _validate_v2_without_encoder(directory: Path, manifest: dict[str, Any], *, store_root: Path) -> GenerationStores:
    """Validate a V2 descriptor using its embedded encoder metadata dictionary (when Encoder is absent)."""

    class _MetaProxy:
        def __init__(self, metadata: dict[str, Any], dimensions: int) -> None:
            self.metadata = metadata
            self.dimensions = dimensions

    return validate_v2_descriptor(
        directory,
        manifest,
        _MetaProxy(manifest["encoder"], manifest["dimensions"]),
        store_root=store_root,
    )


@serialized_writer
def recover_generation(
    root: Path,
    target_generation: str,
    encoder: Any = None,
    *,
    pointer_file: str = "active.json",
) -> dict[str, Any]:
    """Fail-closed atomic rollback or recovery across V1 and V2 generations."""
    return activate_generation(root, target_generation, encoder=encoder, pointer_file=pointer_file)


@serialized_writer
def publish_knowledge_update(
    root: Path,
    encoder: Any,
    *,
    source: Any,
    manifest: dict[str, Any],
    documents: list[dict[str, Any]],
    activate: bool = True,
    pointer_file: str = "active.json",
    knowledge_cap_bytes: int = PATH_A_MAX_KNOWLEDGE_BYTES,
    workspace_cap_bytes: int = PATH_A_MAX_WORKSPACE_BYTES,
    fail_at: str | None = None,
) -> dict[str, Any]:
    """Ingest a knowledge-source update into a new lightweight V2 generation without copying the structured DB."""
    if not getattr(source, "enabled", False) or getattr(source, "license_review", None) != "reviewed":
        raise PermissionError("Cannot publish knowledge update for unreviewed or disabled source")
    parent_dir, parent_ptr, parent_manifest = read_generation_pointer(root, pointer_file="active.json")
    parent_fmt = parent_manifest.get("format")
    if parent_fmt == DESCRIPTOR_FORMAT_V1:
        structured_db = (parent_dir / "metadata.sqlite").resolve()
        knowledge_src = structured_db
        graph_db = structured_db
        structured_role = "adopted_immutable_v1"
        graph_role = "shared_with_structured"
    elif parent_fmt == DESCRIPTOR_FORMAT_V2:
        parent_stores = validate_v2_descriptor(parent_dir, parent_manifest, encoder, store_root=root)
        structured_db = parent_stores.structured_db
        knowledge_src = parent_stores.knowledge_db
        graph_db = parent_stores.graph_db
        structured_role = parent_stores.structured_role
        graph_role = parent_stores.graph_role
    else:
        raise ValueError("Unsupported parent generation format")

    from ..retrieval.index import Index

    previous = Index(parent_dir, encoder, store_root=root)
    new_gen = "generation-" + uuid.uuid4().hex
    staging_root = root / "data/indexes/.staging"
    staging_work = staging_root / f"know-{new_gen}"
    staged_dir = staging_work / new_gen
    staged_dir.mkdir(parents=True, exist_ok=True)
    tracker = StagingBudgetTracker(
        root,
        staging_work,
        knowledge_cap_bytes=knowledge_cap_bytes,
        workspace_cap_bytes=workspace_cap_bytes,
    )
    target_dir = root / "data/indexes" / new_gen
    promoted = False
    pointer_swapped = False
    completed = False
    try:
        tracker.check(0, phase="knowledge_update_start")
        know_path = staged_dir / "knowledge.sqlite"
        # Extract lightweight knowledge base without copying structured tables; build document graph after update.
        build_knowledge_database(
            knowledge_src,
            know_path,
            tracker=tracker,
            max_bytes=knowledge_cap_bytes,
            build_doc_graph=False,
        )
        # Import new knowledge snapshot solely inside the staged knowledge DB.
        import_snapshot(
            know_path,
            source,
            manifest,
            documents=documents,
            resource_check=lambda anticipated: tracker.check(max(0, anticipated), phase="knowledge_import"),
        )
        # Rebuild chunks + chunk_fts + reuse unchanged vectors by exact model input where possible.
        old_input_to_pos: dict[str, int] = {}
        with connect(knowledge_src, True) as old_db:
            for r in old_db.execute(
                "SELECT c.id chunk_id, c.text, d.title FROM chunks c JOIN documents d ON d.id=c.document_id"
            ):
                pos = previous.id_to_pos.get(r["chunk_id"])
                if pos is not None:
                    old_input_to_pos[digest(r["title"] + "\n" + r["text"])] = pos

        mapping: list[dict[str, str]] = []
        vectors_rows: list[np.ndarray] = []
        encode_queue: list[tuple[int, str]] = []
        exclusions = 0
        with connect(know_path, False) as kdb:
            kdb.execute("DELETE FROM chunk_fts")
            kdb.execute("DELETE FROM chunks")
            kdb.execute("DELETE FROM exclusions")
            docs = kdb.execute(
                "SELECT d.* FROM documents d JOIN snapshots s ON s.id=d.snapshot_id "
                "WHERE s.active=1 AND s.status='ready' ORDER BY d.id"
            )
            for doc in docs:
                text, reasons = clean(doc["body"])
                for reason in reasons:
                    kdb.execute("INSERT INTO exclusions VALUES(?,?,?)", (doc["snapshot_id"], doc["id"], reason))
                    exclusions += 1
                for ordinal, (excerpt, tokens) in enumerate(chunk(text, doc["title"], encoder)):
                    text_hash = digest(excerpt)
                    chunk_id = digest(doc["id"] + str(ordinal) + text_hash + json.dumps(encoder.metadata, sort_keys=True))
                    tracker.check(len(excerpt.encode())*16+(len(mapping)+1)*encoder.dimensions*4*3+1048576,phase="before_chunk_write")
                    kdb.execute("INSERT INTO chunks VALUES(?,?,?,?,?,?)", (chunk_id, doc["id"], ordinal, excerpt, tokens, text_hash))
                    kdb.execute("INSERT INTO chunk_fts VALUES(?,?,?)", (chunk_id, doc["title"], excerpt))
                    model_input_key = digest(doc["title"] + "\n" + excerpt)
                    tracker.check((len(mapping)+1)*encoder.dimensions*4*3+1048576,phase="before_vector_working_set")
                    idx_pos = len(mapping)
                    mapping.append({"chunk_id": chunk_id, "text_hash": text_hash})
                    reused_pos = old_input_to_pos.get(model_input_key)
                    if reused_pos is not None:
                        vectors_rows.append(np.asarray(previous.vectors[reused_pos], dtype=np.float32))
                    else:
                        vectors_rows.append(np.zeros((encoder.dimensions,), dtype=np.float32))
                        encode_queue.append((idx_pos, doc["title"] + "\n" + excerpt))
            doc_graph_meta = build_document_graph(kdb, preserve_created_from=knowledge_src, resource_check=lambda n: tracker.check(n,phase="knowledge_graph_write"))
            doc_graph_check = verify_graph_integrity(kdb)
            if not doc_graph_check.get("valid"):
                raise ValueError("Updated knowledge document graph failed integrity check")
            if kdb.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Updated knowledge DB failed integrity check")
            if kdb.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Updated knowledge DB failed foreign_key_check")
        if not mapping:
            raise ValueError("No curated chunks to index")
        if encode_queue:
            for start in range(0,len(encode_queue),16):
                batch = encode_queue[start:start+16]
                encoded = encoder.encode([txt for _,txt in batch])
                for row_i,(target_pos,_) in enumerate(batch):
                    vectors_rows[target_pos] = np.asarray(encoded[row_i],dtype=np.float32)

        matrix = np.ascontiguousarray(np.vstack(vectors_rows), dtype=np.float32)
        tracker.check(matrix.nbytes+1048576,phase="before_vector_save")
        np.save(staged_dir / "vectors.npy", matrix, allow_pickle=False)
        if parent_manifest["backend"] == "faiss":
            import faiss

            tracker.check(matrix.nbytes+1048576,phase="before_faiss_save")
            faiss_idx = faiss.IndexFlatIP(encoder.dimensions)
            faiss_idx.add(matrix)
            faiss.write_index(faiss_idx, str(staged_dir / "index.faiss"))
        tracker.check(0, phase="knowledge_vectors_built", knowledge_only_bytes=disk_bytes(staged_dir))

        with connect(graph_db, True) as gdb:
            graph_meta = verify_graph_integrity(gdb)
            if not graph_meta.get("valid"):
                raise ValueError("Parent structured/graph store failed integrity check")
        combined_graph_meta = {
            **graph_meta,
            "ownership": "split_structured_plus_document_overlay",
            "document_graph_in_knowledge_db": True,
            "document_graph": doc_graph_meta,
        }

        descriptor = _build_descriptor_for_staged_dir(
            store_root=root,
            staged_dir=staged_dir,
            final_dir=target_dir,
            structured_db=structured_db,
            knowledge_db=know_path,
            final_knowledge_db=target_dir / "knowledge.sqlite",
            graph_db=graph_db,
            structured_role=structured_role,
            graph_role=graph_role,
            encoder_metadata=encoder.metadata,
            backend=parent_manifest["backend"],
            dimensions=encoder.dimensions,
            mapping=mapping,
            exclusions=exclusions,
            graph=combined_graph_meta,
            parent_generation=parent_dir.name,
            recovery={
                "predecessor_generation": parent_dir.name,
                "predecessor_manifest_hash": parent_ptr["manifest_hash"],
                "rollback_eligible": True,
                "strategy": "knowledge_only_v2_update",
            },
            publication_state="published" if activate else "staged",
            source_generation_for_structured=parent_dir.name,
            extra={
                "reused_vectors": len(mapping) - len(encode_queue),
                "reembedded_vectors": len(encode_queue),
            },
        )
        manifest_path = staged_dir / "manifest.json"
        tracker.check(len(json.dumps(descriptor).encode())*2+1048576,phase="before_descriptor_write")
        atomic_json(manifest_path, descriptor)
        manifest_sha = file_digest(manifest_path)

        if fail_at == "before_promote":
            raise OSError("Synthetic failure before promoting knowledge update")
        tracker.check(0,phase="before_promotion")
        os.replace(staged_dir, target_dir)
        tracker.track(target_dir)
        promoted = True
        if fail_at == "after_promote":
            raise OSError("Synthetic failure right after promoting knowledge update")
        _open_generation_index(target_dir, encoder, root)

        if activate:
            if fail_at == "before_pointer":
                raise OSError("Synthetic failure before pointer activation")
            tracker.check(0,phase="before_pointer_publication")
            activate_generation(root, target_dir.name, encoder=encoder, pointer_file=pointer_file)
            pointer_swapped = True
            if fail_at == "after_pointer":
                raise OSError("Synthetic failure after pointer activation")

        completed = True
        return {
            "generation": target_dir.name,
            "manifest_hash": manifest_sha,
            "structured_db": relative_asset_path(root, structured_db),
            "structured_duplicated": False,
            "document_graph": doc_graph_meta,
            "reused_vectors": len(mapping) - len(encode_queue),
            "reembedded_vectors": len(encode_queue),
            "activated": bool(activate),
            "staging_budget": tracker.summary(),
        }
    finally:
        previous.close()
        if not completed and promoted and not pointer_swapped:
            cleanup_failed_artifacts(root, target_dir=target_dir)
        cleanup_owned_path(root, staging_work)
        if staging_root.exists() and not any(staging_root.iterdir()):
            staging_root.rmdir()


@serialized_writer
def publish_structured_update(
    root: Path,
    encoder: Any,
    *,
    source: Any,
    manifest: dict[str, Any],
    records: list[dict[str, Any]] = (),
    kev: list[dict[str, Any]] = (),
    epss: list[dict[str, Any]] = (),
    advisories: list[dict[str, Any]] = (),
    cpe_items: list[dict[str, Any]] = (),
    cpe_matches_rows: list[dict[str, Any]] = (),
    activate: bool = True,
    pointer_file: str = "active.json",
    managed_limit_bytes: int | None = None,
    reserve_bytes: int = PHYSICAL_RESERVE_BYTES,
    fail_at: str | None = None,
) -> dict[str, Any]:
    """Ingest structured updates into a new immutable content-addressed store without mutating active/adopted DBs."""
    parent_dir, parent_ptr, parent_manifest = read_generation_pointer(root, pointer_file="active.json")
    parent_fmt = parent_manifest.get("format")
    if parent_fmt == DESCRIPTOR_FORMAT_V1:
        base_structured = (parent_dir / "metadata.sqlite").resolve()
        base_knowledge = base_structured
    elif parent_fmt == DESCRIPTOR_FORMAT_V2:
        parent_stores = validate_v2_descriptor(parent_dir, parent_manifest, encoder, store_root=root)
        base_structured = parent_stores.structured_db
        base_knowledge = parent_stores.knowledge_db
    else:
        raise ValueError("Unsupported parent generation format")

    # Realistic peak capacity preflight accounting for full immutable DB copy + rollback headroom + V2 dir.
    base_size = base_structured.stat().st_size
    limit_b = int(managed_limit_bytes if managed_limit_bytes is not None else Registry().limits["disk_bytes"])
    budget = Budget(root, 0, limit_b)
    budget.reserve_bytes = reserve_bytes
    rollback_margin = min(512 * 1024**2, max(32 * 1024**2, base_size // 10))
    know_est = base_knowledge.stat().st_size if base_knowledge != base_structured else 32 * 1024**2
    knowledge_stage_est = min(PATH_A_MAX_WORKSPACE_BYTES, max(32 * 1024**2, know_est + 32 * 1024**2))
    projected_required = base_size + rollback_margin + knowledge_stage_est
    managed_now = disk_bytes(root / "data") + disk_bytes(root / "models")
    free_now = shutil.disk_usage(root).free
    if managed_now + projected_required > limit_b or free_now - projected_required < reserve_bytes:
        raise ResourceLimit(
            f"Structured update preflight rejected: managed={managed_now} required={projected_required} limit={limit_b} free={free_now} reserve={reserve_bytes}"
        )

    storage_root = root / "data/storage/structured"
    staging_struct_dir = storage_root / ".staging" / uuid.uuid4().hex
    staging_struct_dir.mkdir(parents=True, exist_ok=True)
    new_gen = "generation-" + uuid.uuid4().hex
    staging_idx_dir = root / "data/indexes/.staging" / f"struct-{new_gen}"
    staged_gen_dir = staging_idx_dir / new_gen
    staged_gen_dir.mkdir(parents=True, exist_ok=True)
    target_dir = root / "data/indexes" / new_gen

    tracker = StagingBudgetTracker(root,staging_idx_dir,
        workspace_cap_bytes=base_size+rollback_margin+PATH_A_MAX_WORKSPACE_BYTES,
        managed_limit_bytes=limit_b,reserve_bytes=reserve_bytes)
    tracker.track(staging_struct_dir)
    created_struct_obj: Path | None = None
    promoted = False
    pointer_swapped = False
    completed = False
    try:
        tracker.check(base_size+1048576,phase="before_structured_copy")
        staged_struct = staging_struct_dir / "structured.sqlite"
        with connect(base_structured, True) as src:
            dst = sqlite3.connect(staged_struct)
            try:
                src.backup(dst)
            finally:
                dst.close()
        import_snapshot(
            staged_struct,
            source,
            manifest,
            records=records,
            kev=kev,
            epss=epss,
            advisories=advisories,
            cpe_items=cpe_items,
            cpe_matches_rows=cpe_matches_rows,
            resource_check=lambda n: (tracker.check(n,phase="structured_import"), TransactionBudgetGuard(budget)(n)),
        )
        tracker.check(0,phase="after_structured_import")
        with connect(staged_struct, False) as sdb:
            graph_meta = build_evidence_graph(sdb, resource_check=lambda n: tracker.check(n,phase="structured_graph_write"))
            check = verify_graph_integrity(sdb)
            if not check["valid"] or sdb.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Updated structured DB failed integrity verification")
            if sdb.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Updated structured DB failed foreign key verification")
        struct_sha = file_digest(staged_struct)
        final_struct = storage_root / f"structured-{struct_sha}.sqlite"
        if not final_struct.exists():
            os.replace(staged_struct, final_struct)
            created_struct_obj = final_struct
            tracker.track(final_struct)
        elif file_digest(final_struct) != struct_sha:
            raise ValueError("Existing immutable structured object checksum mismatch")

        know_path = staged_gen_dir / "knowledge.sqlite"
        know_info = build_knowledge_database(base_knowledge, know_path, build_doc_graph=False,tracker=tracker)
        # Keep non-knowledge structured snapshots synchronized inside staged knowledge metadata & refresh doc graph.
        with connect(final_struct, True) as sdb, connect(know_path, False) as kdb:
            k_doc_sources = {
                r[0]
                for r in kdb.execute("SELECT DISTINCT s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id")
            }
            for s_src in sdb.execute("SELECT id, canonical_url, license_url, license_status FROM sources"):
                kdb.execute(
                    "INSERT INTO sources VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "canonical_url=excluded.canonical_url,license_url=excluded.license_url,license_status=excluded.license_status",
                    tuple(s_src),
                )
            for s_snap in sdb.execute(
                "SELECT id, source_id, revision, fetched_at, sha256, path, kind, active, status FROM snapshots"
            ):
                if s_snap["source_id"] not in k_doc_sources and s_snap["source_id"] not in KNOWLEDGE_SOURCE_IDS:
                    kdb.execute("UPDATE snapshots SET active=0 WHERE source_id=?", (s_snap["source_id"],))
                    kdb.execute(
                        "INSERT INTO snapshots(id, source_id, revision, fetched_at, sha256, path, kind, active, status) "
                        "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                        "active=excluded.active,status=excluded.status",
                        tuple(s_snap),
                    )
            doc_graph_meta = build_document_graph(kdb, preserve_created_from=base_knowledge,resource_check=lambda n: tracker.check(n,phase="structured_document_graph_write"))
            doc_graph_check = verify_graph_integrity(kdb)
            if not doc_graph_check.get("valid"):
                raise ValueError("Knowledge DB document graph failed integrity verification")
        know_info["sha256"] = file_digest(know_path)
        know_info["bytes"] = know_path.stat().st_size
        tracker.check((parent_dir/"vectors.npy").stat().st_size*2+1048576,phase="before_structured_vector_copy")
        shutil.copyfile(parent_dir / "vectors.npy", staged_gen_dir / "vectors.npy")
        if parent_manifest["backend"] == "faiss":
            shutil.copyfile(parent_dir / "index.faiss", staged_gen_dir / "index.faiss")

        descriptor = _build_descriptor_for_staged_dir(
            store_root=root,
            staged_dir=staged_gen_dir,
            final_dir=target_dir,
            structured_db=final_struct,
            knowledge_db=know_path,
            final_knowledge_db=target_dir / "knowledge.sqlite",
            graph_db=final_struct,
            structured_role="immutable_structured_object",
            graph_role="shared_with_structured",
            encoder_metadata=parent_manifest["encoder"],
            backend=parent_manifest["backend"],
            dimensions=parent_manifest["dimensions"],
            mapping=parent_manifest["mapping"],
            exclusions=know_info["counts"]["exclusions"],
            graph={
                **graph_meta,
                **check,
                "ownership": "split_structured_plus_document_overlay",
                "document_graph_in_knowledge_db": True,
                "document_graph": doc_graph_meta,
            },
            parent_generation=parent_dir.name,
            recovery={
                "predecessor_generation": parent_dir.name,
                "predecessor_manifest_hash": parent_ptr["manifest_hash"],
                "rollback_eligible": True,
                "strategy": "immutable_structured_v2_update",
            },
            publication_state="published" if activate else "staged",
            source_generation_for_structured=target_dir.name,
        )
        tracker.check(len(json.dumps(descriptor).encode())*2+1048576,phase="before_descriptor_write")
        atomic_json(staged_gen_dir / "manifest.json", descriptor)
        if fail_at == "before_promote":
            raise OSError("Synthetic failure before structured V2 promotion")
        tracker.check(0,phase="before_promotion")
        os.replace(staged_gen_dir, target_dir)
        tracker.track(target_dir)
        promoted = True
        if fail_at == "after_promote":
            raise OSError("Synthetic failure right after structured V2 promotion")
        _open_generation_index(target_dir, encoder, root)

        if activate:
            if fail_at == "before_pointer":
                raise OSError("Synthetic failure before pointer activation")
            tracker.check(0,phase="before_pointer_publication")
            activate_generation(root, target_dir.name, encoder=encoder, pointer_file=pointer_file)
            pointer_swapped = True
            if fail_at == "after_pointer":
                raise OSError("Synthetic failure after pointer activation")

        completed = True
        return {
            "generation": target_dir.name,
            "manifest_hash": file_digest(target_dir / "manifest.json"),
            "structured_db": relative_asset_path(root, final_struct),
            "structured_sha256": struct_sha,
            "knowledge_db": relative_asset_path(root, target_dir / "knowledge.sqlite"),
            "activated": bool(activate),
            "staging_budget": tracker.summary(),
            "capacity_projection": {
                "base_structured_bytes": base_size,
                "rollback_margin_bytes": rollback_margin,
                "knowledge_stage_estimate_bytes": knowledge_stage_est,
                "projected_required_bytes": projected_required,
                "managed_before_bytes": managed_now,
                "managed_limit_bytes": limit_b,
                "physical_free_before_bytes": free_now,
                "physical_reserve_bytes": reserve_bytes,
            },
        }
    finally:
        if not completed and not pointer_swapped:
            cleanup_failed_artifacts(
                root,
                target_dir=target_dir if promoted else None,
                created_struct_obj=created_struct_obj,
            )
        cleanup_owned_path(root, staging_struct_dir)
        cleanup_owned_path(root, staging_idx_dir)
        struct_staging_parent = storage_root / ".staging"
        if struct_staging_parent.exists() and not any(struct_staging_parent.iterdir()):
            struct_staging_parent.rmdir()
        idx_staging_parent = root / "data/indexes/.staging"
        if idx_staging_parent.exists() and not any(idx_staging_parent.iterdir()):
            idx_staging_parent.rmdir()


def product_evidence_for_stores(stores: GenerationStores, product: str, *, version: str | None = None,
                                cve_id: str | None = None, ecosystem: str | None = None, limit: int = 20) -> dict[str, Any]:
    if stores.discovery_db is None or cve_id is not None:
        return structured_product_evidence_for_stores(stores,product,version=version,cve_id=cve_id,ecosystem=ecosystem,limit=limit)
    from ..retrieval.discovery import product_candidates, merge_product_routes
    legacy = structured_product_evidence_for_stores(stores,product,version=version,ecosystem=ecosystem,limit=50)
    projection = product_candidates(stores.discovery_db,stores.structured_db,product,version=version,ecosystem=ecosystem,limit=500)
    return merge_product_routes(legacy,projection,product=product,version=version,ecosystem=ecosystem,limit=limit)


def structured_product_evidence_for_stores(
    stores: GenerationStores,
    product: str,
    *,
    version: str | None = None,
    cve_id: str | None = None,
    ecosystem: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Query structured applicability using both structured_db and graph_db of one generation."""
    if stores.graph_db == stores.structured_db:
        with connect(stores.structured_db, readonly=True) as sdb:
            return query_product_evidence(
                sdb,
                product,
                version=version,
                cve_id=cve_id,
                ecosystem=ecosystem,
                limit=limit,
            )
    with connect(stores.structured_db, readonly=True) as sdb, connect(stores.graph_db, readonly=True) as gdb:
        return query_product_evidence(
            sdb,
            product,
            version=version,
            cve_id=cve_id,
            ecosystem=ecosystem,
            limit=limit,
            graph_db=gdb,
        )


def related_evidence_for_stores(
    stores: GenerationStores,
    identifier: str,
    *,
    depth: int = 1,
    limit: int = 25,
) -> dict[str, Any]:
    """Traverse graph relationships combining structured/graph DB with active knowledge document graph."""
    if stores.knowledge_db == stores.graph_db:
        with connect(stores.graph_db, readonly=True) as gdb:
            return get_related_evidence(gdb, identifier, depth=depth, limit=limit)
    with connect(stores.graph_db, readonly=True) as gdb, connect(stores.knowledge_db, readonly=True) as kdb:
        return get_related_evidence(gdb, identifier, depth=depth, limit=limit, knowledge_db=kdb)


def inspect_storage_retention(
    root: Path,
    *,
    managed_limit_bytes: int | None = None,
    reserve_bytes: int = PHYSICAL_RESERVE_BYTES,
) -> dict[str, Any]:
    """Classify generation and structured-object retention safely without mutating any data."""
    root_res = root.resolve()
    limit_b = int(managed_limit_bytes if managed_limit_bytes is not None else Registry().limits["disk_bytes"])
    managed_now = disk_bytes(root_res / "data") + disk_bytes(root_res / "models")
    free_now = shutil.disk_usage(root_res).free

    pointers = _iter_pointer_payloads(root_res)
    active_gen = None
    active_ptr_path = root_res / "data/indexes/active.json"
    if active_ptr_path.is_file():
        try:
            active_gen = json.loads(active_ptr_path.read_text(encoding="utf-8")).get("generation")
        except (OSError, ValueError):
            active_gen = None

    referenced_gens: set[str] = set()
    for ptr in pointers:
        for k in ("generation", "previous_generation"):
            val = ptr.get(k)
            if isinstance(val, str) and val:
                referenced_gens.add(val)

    generations_info: list[dict[str, Any]] = []
    referenced_struct_paths: dict[Path, list[str]] = {}
    indexes_dir = root_res / "data/indexes"
    if indexes_dir.is_dir():
        for gdir in sorted(indexes_dir.iterdir()):
            if not gdir.is_dir() or not gdir.name.startswith("generation-"):
                continue
            mpath = gdir / "manifest.json"
            gbytes = disk_bytes(gdir)
            if not mpath.is_file():
                generations_info.append({"generation": gdir.name, "role": "incomplete_orphan", "bytes": gbytes})
                continue
            try:
                man = json.loads(mpath.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                generations_info.append({"generation": gdir.name, "role": "corrupt_manifest", "bytes": gbytes})
                continue
            fmt = man.get("format")
            pub_state = man.get("publication_state", "published" if fmt == DESCRIPTOR_FORMAT_V1 else "unknown")
            if gdir.name == active_gen:
                role = "active"
            elif pub_state == "staged":
                role = "staged_candidate"
            else:
                role = "historical_recovery"
            generations_info.append({"generation": gdir.name, "format": fmt, "role": role, "publication_state": pub_state, "bytes": gbytes})
            stores = man.get("stores")
            if isinstance(stores, dict):
                for s_key in ("structured", "graph"):
                    rel = (stores.get(s_key) or {}).get("path") if isinstance(stores.get(s_key), dict) else None
                    if isinstance(rel, str) and rel:
                        p_res = (root_res / rel).resolve()
                        referenced_struct_paths.setdefault(p_res, []).append(gdir.name)
            elif fmt == DESCRIPTOR_FORMAT_V1:
                meta = (gdir / "metadata.sqlite").resolve()
                if meta.is_file():
                    referenced_struct_paths.setdefault(meta, []).append(gdir.name)

    struct_objects: list[dict[str, Any]] = []
    unreferenced_obj_bytes = 0
    struct_dir = root_res / "data/storage/structured"
    if struct_dir.is_dir():
        for obj in sorted(struct_dir.glob("structured-*.sqlite")):
            obj_res = obj.resolve()
            refs = sorted(set(referenced_struct_paths.get(obj_res, [])))
            sz = int(obj.stat().st_size)
            state = reference_state(root_res,asset=obj)
            if not refs and state == ReferenceState.UNREFERENCED:
                unreferenced_obj_bytes += sz
            struct_objects.append({"path": obj.relative_to(root_res).as_posix(), "bytes": sz,
                "referenced_by": refs,"reference_state":state.value})

    orphan_gen_bytes = sum(g["bytes"] for g in generations_info if g["role"] in ("incomplete_orphan", "corrupt_manifest"))
    staging_leftovers_bytes = 0
    for s_left in (root_res / "data/indexes/.staging", struct_dir / ".staging"):
        if s_left.exists():
            staging_leftovers_bytes += disk_bytes(s_left)

    root_db = root_res / "data/databases/intelligence.sqlite"
    root_db_bytes = int(root_db.stat().st_size) if root_db.is_file() else 0
    active_struct_bytes = 0
    active_know_bytes = 0
    if active_gen:
        try:
            active_resolved = resolve_active_database_paths(root_res)
            active_struct_bytes = int(active_resolved["structured_db"].stat().st_size) if active_resolved["structured_db"].is_file() else 0
            active_know_bytes = int(active_resolved["knowledge_db"].stat().st_size) if active_resolved["knowledge_db"].is_file() else 0
        except (OSError, ValueError):
            pass

    rollback_margin = min(512 * 1024**2, max(32 * 1024**2, active_struct_bytes // 10))
    know_stage = min(PATH_A_MAX_WORKSPACE_BYTES, max(32 * 1024**2, (active_know_bytes if active_know_bytes != active_struct_bytes else 32 * 1024**2) + 32 * 1024**2))
    nominal_struct_peak_bytes = active_struct_bytes + rollback_margin + know_stage
    # Match the producer's initial full workspace/knowledge reservation, rather
    # than claiming feasibility from its smaller nominal copy estimate alone.
    next_struct_peak_bytes = max(nominal_struct_peak_bytes,
        active_struct_bytes + rollback_margin + PATH_A_MAX_KNOWLEDGE_BYTES + PATH_A_MAX_WORKSPACE_BYTES)
    one_time_root_reclaimable = root_db_bytes if root_db_bytes > 0 else 0
    projected_after_root_retirement = managed_now - one_time_root_reclaimable
    projected_free_after_root_retirement = free_now + one_time_root_reclaimable
    headroom_after_root_retirement = max(0, limit_b - projected_after_root_retirement)
    sustainable_after_root_only = (
        active_struct_bytes > 0
        and projected_after_root_retirement + next_struct_peak_bytes <= limit_b
        and projected_free_after_root_retirement - next_struct_peak_bytes >= reserve_bytes
    )

    return {
        "managed_now_bytes": managed_now,
        "managed_limit_bytes": limit_b,
        "managed_headroom_now_bytes": max(0, limit_b - managed_now),
        "physical_free_bytes": free_now,
        "projected_physical_free_after_root_retirement_bytes": projected_free_after_root_retirement,
        "physical_reserve_bytes": reserve_bytes,
        "root_writer_db_exists": root_db.is_file(),
        "root_writer_db_bytes": root_db_bytes,
        "one_time_root_retirement_reclaimable_bytes": one_time_root_reclaimable,
        "projected_managed_after_root_retirement_bytes": projected_after_root_retirement,
        "projected_headroom_after_root_retirement_bytes": headroom_after_root_retirement,
        "active_structured_db_bytes": active_struct_bytes,
        "estimated_next_structured_update_peak_bytes": next_struct_peak_bytes,
        "nominal_next_structured_update_peak_bytes": nominal_struct_peak_bytes,
        "structured_update_estimate_kind": "full producer reservation including copy, rollback and bounded knowledge/workspace",
        "sustainable_for_two_structured_updates_preserving_history": bool(active_struct_bytes > 0
            and projected_after_root_retirement + active_struct_bytes + next_struct_peak_bytes <= limit_b
            and projected_free_after_root_retirement - active_struct_bytes - next_struct_peak_bytes >= reserve_bytes),
        "sustainable_for_future_structured_update_after_root_retirement_only": sustainable_after_root_only,
        "shortfall_for_concurrent_full_structured_copy_bytes": max(0, (projected_after_root_retirement + next_struct_peak_bytes) - limit_b),
        "unreferenced_structured_objects_bytes": unreferenced_obj_bytes,
        "orphan_generation_bytes": orphan_gen_bytes,
        "staging_leftovers_bytes": staging_leftovers_bytes,
        "generations": generations_info,
        "structured_objects": struct_objects,
        "historical_recovery_generations_preserved": True,
    }


@serialized_writer
def prune_unreferenced_structured_objects(root: Path, *, apply: bool = False) -> dict[str, Any]:
    """Safely report (and optionally remove when apply=True) unreferenced structured objects and incomplete dirs.

    Never deletes historical recovery generations, staged/active generations, or data/databases/intelligence.sqlite.
    """
    retention = inspect_storage_retention(root)
    candidates = [obj["path"] for obj in retention["structured_objects"] if not obj["referenced_by"]]
    incomplete = [
        f"data/indexes/{g['generation']}"
        for g in retention["generations"]
        if g["role"] == "incomplete_orphan"
    ]
    outcomes: list[dict[str, Any]] = []
    if apply:
        for rel in candidates:
            result = cleanup_failed_artifacts(root,created_struct_obj=root/rel)
            outcomes.extend(result['outcomes'])
        for rel in incomplete:
            result = cleanup_failed_artifacts(root,target_dir=root/rel)
            outcomes.extend(result['outcomes'])
    return {'apply':bool(apply),'candidate_structured_objects':candidates,
        'candidate_incomplete_generations':incomplete,
        'removed':[Path(r['path']).relative_to(root).as_posix() for r in outcomes if r['state']=='removed'],
        'retained':[r for r in outcomes if r['state']=='retained'],
        'failed':[r for r in outcomes if r['state']=='failed'],
        'historical_recovery_touched':False,'root_db_touched':False}


def coverage_for_stores(stores: GenerationStores) -> dict[str, Any]:
    """Compute source coverage consistently for monolithic V1 or split V2 stores."""
    if stores.knowledge_db == stores.structured_db and stores.graph_db == stores.structured_db:
        with connect(stores.structured_db, readonly=True) as sdb:
            return source_coverage_summary(sdb)
    with connect(stores.structured_db, readonly=True) as sdb, connect(stores.knowledge_db, readonly=True) as kdb:
        if stores.graph_db == stores.structured_db:
            return source_coverage_summary(sdb, knowledge_db=kdb)
        with connect(stores.graph_db, readonly=True) as gdb:
            return source_coverage_summary(sdb, knowledge_db=kdb, graph_db=gdb)


def check_stores_ready(stores: GenerationStores) -> bool:
    """Check read-only SQLite connectivity across every unique DB in the generation."""
    seen: list[Path] = []
    for candidate in (stores.structured_db, stores.knowledge_db, stores.graph_db):
        if candidate not in seen:
            seen.append(candidate)
    for path in seen:
        with connect(path, readonly=True) as db:
            if db.execute("SELECT 1").fetchone()[0] != 1:
                return False
    return True


def store_status_summary(stores: GenerationStores, manifest: dict[str, Any]) -> dict[str, Any]:
    """Collect active counts and snapshot summaries across V1/V2 generation DBs."""
    with connect(stores.structured_db, readonly=True) as sdb:
        cve_count = sdb.execute("SELECT count(*) FROM cve").fetchone()[0]
    with connect(stores.knowledge_db, readonly=True) as kdb:
        doc_count = kdb.execute(
            "SELECT count(*) FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1"
        ).fetchone()[0]
    if stores.knowledge_db == stores.structured_db:
        with connect(stores.structured_db, readonly=True) as sdb:
            snapshots = [
                dict(r)
                for r in sdb.execute(
                    "SELECT id,source_id,revision,fetched_at,kind,status FROM snapshots WHERE active=1 ORDER BY source_id"
                )
            ]
    else:
        snap_sql = "SELECT id,source_id,revision,fetched_at,kind,status FROM snapshots WHERE active=1 ORDER BY source_id"
        with connect(stores.structured_db, readonly=True) as sdb:
            s_by_src = {r["source_id"]: dict(r) for r in sdb.execute(snap_sql)}
        with connect(stores.knowledge_db, readonly=True) as kdb:
            k_by_src = {r["source_id"]: dict(r) for r in kdb.execute(snap_sql)}
            doc_sources = {
                r[0]
                for r in kdb.execute(
                    "SELECT DISTINCT s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
                )
            }
        merged = dict(s_by_src)
        for src_id, row in k_by_src.items():
            if src_id in doc_sources or src_id in KNOWLEDGE_SOURCE_IDS or src_id not in merged:
                merged[src_id] = row
        snapshots = [merged[k] for k in sorted(merged)]
    return {
        "cve_identities": cve_count,
        "active_documents": doc_count,
        "active_snapshots": snapshots,
        "snapshot_set_id": digest(str(manifest["snapshots"])),
    }
