"""Clean, strictly read-only integration interface for the NeuroPwn CVE & RAG Intelligence Agent.

Exposes structured vulnerability records, hybrid evidence retrieval, citation
verification, and provenance status without network, filesystem write, or
command-execution capabilities.
"""
from __future__ import annotations

import json
import threading
from functools import wraps
from pathlib import Path
from typing import Any

from .common import ROOT, disk_bytes, file_digest
from .graph import MAX_GRAPH_DEPTH, MAX_GRAPH_LIMIT
from .retrieval.embedding import BGEEncoder, Encoder, FixtureEncoder
from .retrieval.index import Index
from .retrieval.query import Evidence, QueryResponse, Retriever
from .storage.database import connect, cve_lookup
from .storage.descriptor import (
    coverage_for_stores,
    product_evidence_for_stores,
    related_evidence_for_stores,
    store_status_summary,
)

from .validation import bounded_integer, bounded_text, normalize_cve, validate_product, validate_query


def _open_call(method):
    @wraps(method)
    def guarded(self, *args, **kwargs):
        with self._resource_lock:
            if self._closed:
                raise RuntimeError("ReadOnlyIntelligence is closed")
            return method(self, *args, **kwargs)
    return guarded


class ReadOnlyIntelligence:
    """Offline, read-only facade over the active NeuroPwn intelligence store."""

    def __init__(self, root: Path, retriever: Retriever, *, dataset: str = "official", owns_index: bool = False) -> None:
        self._root = root
        self._dataset = dataset
        self._retriever = retriever
        self._owns_index = owns_index
        self._resource_lock = threading.RLock()
        self._closed = False
        self._index_released = False

    def close(self) -> None:
        """Close this facade; release only an explicitly owned index, once."""
        with self._resource_lock:
            self._closed = True
            if self._owns_index and not self._index_released:
                self._retriever.index.close()
                self._index_released = True

    def __enter__(self) -> ReadOnlyIntelligence:
        with self._resource_lock:
            if self._closed:
                raise RuntimeError("ReadOnlyIntelligence is closed")
            return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @classmethod
    def open(cls, root: Path | str = ROOT, *, dataset: str = "official", generation: str | None = None) -> ReadOnlyIntelligence:
        """Load the active frozen index and encoder in offline read-only mode."""
        root_path = Path(root)
        if dataset not in ("official", "fixtures"):
            raise ValueError("dataset must be 'official' or 'fixtures'")
        store_root = root_path if dataset == "official" else root_path / "data/fixture-workspace"
        encoder: Encoder = (
            FixtureEncoder()
            if dataset == "fixtures"
            else BGEEncoder(root_path / "models/bge-small-en-v1.5")
        )
        if generation is not None:
            from .storage.descriptor import validate_generation_name
            generation = validate_generation_name(generation)
            index = Index(store_root/'data/indexes'/generation,encoder,store_root=store_root)
        else:
            index = Index.active(store_root, encoder)
        return cls(store_root, Retriever(index), dataset=dataset, owns_index=True)

    @property
    def dataset(self) -> str:
        return self._dataset

    @property
    @_open_call
    def snapshot_ids(self) -> list[str]:
        return [s["id"] for s in self._retriever.index.manifest["snapshots"]]

    @_open_call
    def query(
        self,
        text: str,
        *,
        source_ids: list[str] | None = None,
        types: list[str] | None = None,
        mode: str = "hybrid",
        top_k: int = 5,
        trust_tiers: list[str] | None = None,
        rerank: bool | None = None,
    ) -> QueryResponse:
        """Retrieve ranked, provenance-bearing evidence chunks or exact CVE/CWE records."""
        validate_query(text, mode=mode, top_k=top_k, source_ids=source_ids, types=types, trust_tiers=trust_tiers, rerank=rerank)
        return self._retriever.query(
            text,
            source_ids=source_ids,
            types=types,
            mode=mode,
            top_k=top_k,
            trust_tiers=trust_tiers,
            rerank=rerank,
        )

    @_open_call
    def product_evidence(
        self,
        product: str,
        *,
        version: str | None = None,
        cve_id: str | None = None,
        ecosystem: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Retrieve structured applicability evidence without asserting target exposure."""
        validate_product(product, version=version, cve_id=cve_id, ecosystem=ecosystem, limit=limit)
        return product_evidence_for_stores(
            self._retriever.index.stores,
            product,
            version=version,
            cve_id=cve_id,
            ecosystem=ecosystem,
            limit=limit,
        )

    @_open_call
    def related_evidence(self, identifier: str, *, depth: int = 1, limit: int = 25) -> dict[str, Any]:
        """Traverse documented evidence graph relationships deterministically."""
        bounded_text(identifier, 'identifier', 256)
        bounded_integer(depth, 'depth', MAX_GRAPH_DEPTH)
        bounded_integer(limit, 'limit', MAX_GRAPH_LIMIT)
        return related_evidence_for_stores(
            self._retriever.index.stores,
            identifier,
            depth=depth,
            limit=limit,
        )

    @_open_call
    def source_coverage(self) -> dict[str, Any]:
        """Return per-source provenance, document, chunk, and graph coverage counts."""
        return coverage_for_stores(self._retriever.index.stores)

    @_open_call
    def lookup_cve_record(self, cve_id: str) -> dict[str, Any] | None:
        """Return exact normalized CVE assertions from the read-only database, or None."""
        normalized = normalize_cve(cve_id)
        db_path = self._retriever.index.stores.structured_db
        with connect(db_path, readonly=True) as db:
            return cve_lookup(db, normalized)

    @_open_call
    def lookup_cve(self, cve_id: str, *, source_ids: list[str] | None = None) -> QueryResponse:
        """Return a structured QueryResponse for an exact CVE identifier."""
        normalized = normalize_cve(cve_id)
        return self._retriever.query(normalized, source_ids=source_ids)

    @_open_call
    def resolve(self, evidence: Evidence) -> bool:
        """Verify that an Evidence item matches the active frozen snapshot metadata and hash."""
        return self._retriever.resolve(evidence)

    @_open_call
    def status(self) -> dict[str, Any]:
        """Return read-only status, active generation metadata, and provenance summary."""
        manifest = self._retriever.index.manifest
        stores = self._retriever.index.stores
        summary = store_status_summary(stores, manifest)
        pointer_path = self._root / "data/indexes/active.json"
        if pointer_path.is_file():
            _ = json.loads(pointer_path.read_text(encoding="utf-8"))
        return {
            "dataset": self._dataset,
            "offline": True,
            "read_only": True,
            "generation": self._retriever.index.directory.name,
            "descriptor_format": manifest["format"],
            "citation_namespace": stores.citation_namespace,
            "manifest_hash": file_digest(self._retriever.index.directory / "manifest.json"),
            "backend": manifest["backend"],
            "vector_count": manifest["count"],
            "dimensions": manifest["dimensions"],
            "encoder": {
                "name": manifest["encoder"]["name"],
                "revision": manifest["encoder"]["revision"],
                "fixture": manifest["encoder"].get("fixture", False),
            },
            "cve_identities": summary["cve_identities"],
            "active_documents": summary["active_documents"],
            "active_snapshots": summary["active_snapshots"],
            "snapshot_set_id": summary["snapshot_set_id"],
            "store_bytes": disk_bytes(self._root / "data"),
        }


def open_intelligence(root: Path | str = ROOT, *, dataset: str = "official", generation: str | None = None) -> ReadOnlyIntelligence:
    """Convenience constructor for ReadOnlyIntelligence.open."""
    return ReadOnlyIntelligence.open(root, dataset=dataset, generation=generation)
