"""Persistent, thread-safe, strictly read-only RAG intelligence service."""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from .common import ROOT, disk_bytes, file_digest, utcnow
from .evaluation import peak_rss
from .graph import MAX_GRAPH_DEPTH, MAX_GRAPH_LIMIT
from .retrieval.embedding import BGEEncoder, Encoder, FixtureEncoder
from .retrieval.index import Index
from .retrieval.query import Evidence, QueryResponse, RetrievalConfig, Retriever
from .retrieval.reranker import Reranker, try_load_reranker
from .storage.database import connect, cve_lookup
from .storage.descriptor import (
    check_stores_ready,
    coverage_for_stores,
    product_evidence_for_stores,
    related_evidence_for_stores,
)
from .validation import bounded_integer, bounded_text, normalize_cve, validate_product, validate_query


def _current_rss_bytes() -> int | None:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t)
                for name in (
                    "PeakWorkingSetSize",
                    "WorkingSetSize",
                    "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage",
                    "PagefileUsage",
                    "PeakPagefileUsage",
                )
            ]

        counter = Counters()
        counter.cb = ctypes.sizeof(counter)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(Counters),
            wintypes.DWORD,
        ]
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counter), counter.cb):
            return int(counter.WorkingSetSize)
    return peak_rss()


@dataclass(frozen=True)
class ServiceConfig:
    """Configuration and resource ceilings for PersistentIntelligenceService."""

    root: Path = ROOT
    dataset: str = "official"
    max_concurrent_requests: int = 8
    request_timeout_seconds: float = 30.0
    max_query_bytes: int = 16384
    max_top_k: int = 20
    max_rss_bytes: int | None = None
    max_graph_depth: int = MAX_GRAPH_DEPTH
    max_graph_limit: int = MAX_GRAPH_LIMIT
    enable_rerank: bool = False
    rerank_model_path: Path | None = None
    startup_timeout_seconds: float | None = None
    generation: str | None = None

    def __post_init__(self) -> None:
        if self.dataset not in ("official", "fixtures"):
            raise ValueError("dataset must be 'official' or 'fixtures'")
        if self.generation is not None:
            from .storage.descriptor import validate_generation_name
            validate_generation_name(self.generation)
        if self.max_concurrent_requests < 1:
            raise ValueError("max_concurrent_requests must be >= 1")
        if self.startup_timeout_seconds is not None and self.startup_timeout_seconds <= 0:
            raise ValueError("startup_timeout_seconds must be > 0")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be > 0")
        if not 1 <= self.max_top_k <= 20:
            raise ValueError("max_top_k must be between 1 and 20")
        if not 1 <= self.max_graph_depth <= MAX_GRAPH_DEPTH:
            raise ValueError(f"max_graph_depth must be between 1 and {MAX_GRAPH_DEPTH}")
        if not 1 <= self.max_graph_limit <= MAX_GRAPH_LIMIT:
            raise ValueError(f"max_graph_limit must be between 1 and {MAX_GRAPH_LIMIT}")


class PersistentIntelligenceService:
    """Long-lived read-only intelligence service that loads model and FAISS index once."""

    def __init__(self, config: ServiceConfig | None = None) -> None:
        self.config = config or ServiceConfig()
        self._store_root = (
            self.config.root
            if self.config.dataset == "official"
            else self.config.root / "data/fixture-workspace"
        )
        self._lifecycle_lock = threading.RLock()
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._slots = threading.BoundedSemaphore(self.config.max_concurrent_requests)
        self._state = "stopped"
        self._encoder: Encoder | None = None
        self._retriever: Retriever | None = None
        self._generation: str | None = None
        self._manifest_hash: str | None = None
        self._started_at: str | None = None
        self._started_mono: float | None = None
        self._startup_seconds: float | None = None
        self._in_flight = 0
        self._total_requests = 0
        self._rejected_requests = 0
        self._error_requests = 0
        self._reload_count = 0
        self._latencies_ms: deque[float] = deque(maxlen=4096)
        self._retired_indexes: list[Index] = []
        self._reranker: Reranker | None = None
        self._reranker_status: str = "disabled"
        self._startup_lock = threading.Lock()
        self._startup_thread: threading.Thread | None = None
        self._startup_error: BaseException | None = None

    def __enter__(self) -> PersistentIntelligenceService:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    def start(self) -> dict[str, Any]:
        with self._lifecycle_lock:
            return self._start()

    def _run_background_start(self) -> None:
        try:
            self.start()
        except BaseException as exc:
            with self._startup_lock:
                self._startup_error = exc

    def start_background(self) -> None:
        """Initiate model and index loading on a background thread for fast protocol handshakes."""
        with self._startup_lock:
            if self.state == "ready" or (self._startup_thread is not None and self._startup_thread.is_alive()):
                return
            self._startup_error = None
            thread = threading.Thread(
                target=self._run_background_start,
                name="neuropwn-service-startup",
                daemon=True,
            )
            self._startup_thread = thread
            thread.start()

    def wait_until_ready(self) -> None:
        """Block until background startup finishes or raise any startup failure."""
        with self._startup_lock:
            thread = self._startup_thread
        if thread is not None:
            thread.join(timeout=self.config.startup_timeout_seconds if self.config.startup_timeout_seconds is not None else self.config.request_timeout_seconds)
            if thread.is_alive():
                raise TimeoutError("Service startup is still in progress; retry after checking health")
        with self._startup_lock:
            err = self._startup_error
            if err is not None:
                raise err
        if self.state == "stopped":
            self.start()

    def _start(self) -> dict[str, Any]:
        """Load encoder and active FAISS/FTS index once; idempotent if already ready."""
        with self._lock:
            if self._state == "ready":
                return self.health()
            if self._state != "stopped":
                raise RuntimeError(f"Cannot start service from state '{self._state}'")
            self._state = "starting"
        started = time.perf_counter()
        try:
            encoder: Encoder = (
                FixtureEncoder()
                if self.config.dataset == "fixtures"
                else BGEEncoder(self.config.root / "models/bge-small-en-v1.5")
            )
            index = Index(self._store_root/'data/indexes'/self.config.generation,encoder,store_root=self._store_root) if self.config.generation else Index.active(self._store_root, encoder)
            _ = json.loads((self._store_root / "data/indexes/active.json").read_text(encoding="utf-8"))
            reranker: Reranker | None = None
            reranker_status = "disabled"
            if self.config.enable_rerank and self.config.rerank_model_path is not None:
                reranker, reranker_status = try_load_reranker(self.config.rerank_model_path)
            ret_config = RetrievalConfig(reranker=reranker, rerank=self.config.enable_rerank)
            if index.manifest.get('retrieval_quality'):
                from dataclasses import replace
                ret_config = replace(ret_config,candidate_limit=50,align_evidence_gate=True,literal_grounding=True,technical_discovery=True)
            retriever = Retriever(index, ret_config)
            elapsed = time.perf_counter() - started
            with self._lock:
                self._encoder = encoder
                self._retriever = retriever
                self._reranker = reranker
                self._reranker_status = reranker_status
                self._generation = index.directory.name
                self._manifest_hash = file_digest(index.directory / "manifest.json")
                self._started_at = utcnow()
                self._started_mono = time.monotonic()
                self._startup_seconds = elapsed
                self._state = "ready"
                self._cond.notify_all()
            return self.health()
        except BaseException:
            with self._lock:
                self._encoder = None
                self._retriever = None
                self._generation = None
                self._manifest_hash = None
                self._state = "stopped"
                self._cond.notify_all()
            raise

    def shutdown(self, timeout: float = 10.0) -> dict[str, Any]:
        with self._startup_lock:
            thread = self._startup_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, timeout))
            if thread.is_alive():
                return {"state": self.state, "drained": False, "remaining_in_flight": self._in_flight, "startup_in_progress": True}
        with self._lifecycle_lock:
            return self._shutdown(timeout)

    def _shutdown(self, timeout: float = 10.0) -> dict[str, Any]:
        """Stop accepting new requests, drain active readers gracefully, and release resources."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._lock:
            if self._state == "stopped":
                return {"state": "stopped", "drained": True, "remaining_in_flight": 0}
            self._state = "stopping"
            while self._in_flight > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(timeout=remaining)
            remaining_in_flight = self._in_flight
            drained = remaining_in_flight == 0
            if drained:
                if self._retriever is not None:
                    self._retriever.index.close()
                for retired in self._retired_indexes:
                    retired.close()
                self._retired_indexes.clear()
            if drained:
                self._retriever = None
                self._encoder = None
                self._generation = None
                self._manifest_hash = None
                self._state = "stopped"
            self._cond.notify_all()
            return {"state": self._state, "drained": drained, "remaining_in_flight": remaining_in_flight}

    def reload(self, *, force: bool = False) -> dict[str, Any]:
        with self._lifecycle_lock:
            return self._reload(force=force)

    def _reload(self, *, force: bool = False) -> dict[str, Any]:
        if self.config.generation:
            return {'reloaded':False,'reason':'explicit read-only generation selection','generation':self.config.generation}
        """Atomically reload the active index generation if active.json changed (or force=True).

        Validates the staged generation before swapping; retains the previous active
        retriever if validation fails.
        """
        with self._lock:
            if self._state != "ready" or self._encoder is None:
                raise RuntimeError("Service must be running to reload index")
            encoder = self._encoder
            current_gen = self._generation
            current_hash = self._manifest_hash

        pointer = json.loads((self._store_root / "data/indexes/active.json").read_text(encoding="utf-8"))
        next_gen = pointer["generation"]
        next_hash = pointer["manifest_hash"]
        if not force and next_gen == current_gen and next_hash == current_hash:
            return {
                "reloaded": False,
                "reason": "active generation unchanged",
                "generation": current_gen,
                "manifest_hash": current_hash,
            }

        new_index = Index.active(self._store_root, encoder)
        ret_config = RetrievalConfig(reranker=self._reranker, rerank=self.config.enable_rerank)
        if new_index.manifest.get('retrieval_quality'):
            from dataclasses import replace
            ret_config = replace(ret_config,candidate_limit=50,align_evidence_gate=True,literal_grounding=True,technical_discovery=True)
        new_retriever = Retriever(new_index, ret_config)
        next_gen = new_index.directory.name
        next_hash = file_digest(new_index.directory / "manifest.json")
        with self._lock:
            if self._state != "ready":
                new_index.close()
                raise RuntimeError("Service stopped during reload")
            if self._retriever is not None:
                self._retired_indexes.append(self._retriever.index)
            self._retriever = new_retriever
            self._generation = next_gen
            self._manifest_hash = next_hash
            self._reload_count += 1
            if self._in_flight == 0:
                for retired in self._retired_indexes:
                    retired.close()
                self._retired_indexes.clear()
            return {
                "reloaded": True,
                "previous_generation": current_gen,
                "generation": next_gen,
                "manifest_hash": next_hash,
                "vector_count": new_index.manifest["count"],
                "reload_count": self._reload_count,
            }

    def _acquire_retriever(self) -> Retriever:
        if not self._slots.acquire(timeout=self.config.request_timeout_seconds):
            with self._lock:
                self._rejected_requests += 1
            raise TimeoutError("Concurrency limit reached; request timed out waiting for slot")
        try:
            with self._lock:
                if self._state != "ready" or self._retriever is None:
                    self._rejected_requests += 1
                    raise RuntimeError(f"Service is not ready (state={self._state})")
                self._in_flight += 1
                self._total_requests += 1
                return self._retriever
        except BaseException:
            self._slots.release()
            raise

    def _release_retriever(self, elapsed_ms: float | None, failed: bool = False) -> None:
        try:
            with self._lock:
                self._in_flight = max(0, self._in_flight - 1)
                if elapsed_ms is not None:
                    self._latencies_ms.append(elapsed_ms)
                if self._in_flight == 0:
                    for retired in self._retired_indexes:
                        retired.close()
                    self._retired_indexes.clear()
                    if self._state == "stopping":
                        if self._retriever is not None:
                            self._retriever.index.close()
                        self._retriever = None
                        self._encoder = None
                        self._generation = None
                        self._manifest_hash = None
                        self._state = "stopped"
                if failed:
                    self._error_requests += 1
                self._cond.notify_all()
        finally:
            self._slots.release()

    def _run_with_retriever(self, fn: Any) -> Any:
        retriever = self._acquire_retriever()
        started = time.perf_counter()
        failed = False
        try:
            return fn(retriever)
        except BaseException:
            failed = True
            raise
        finally:
            self._release_retriever((time.perf_counter() - started) * 1000.0, failed=failed)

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
        validate_query(text, mode=mode, top_k=top_k, source_ids=source_ids, types=types,
                       trust_tiers=trust_tiers, rerank=rerank, max_bytes=self.config.max_query_bytes,
                       max_top_k=self.config.max_top_k)
        return self._run_with_retriever(
            lambda r: r.query(
                text,
                source_ids=source_ids,
                types=types,
                mode=mode,
                top_k=top_k,
                trust_tiers=trust_tiers,
                rerank=rerank,
            )
        )

    def lookup_cve(self, cve_id: str, *, source_ids: list[str] | None = None) -> QueryResponse:
        return self.query(normalize_cve(cve_id), source_ids=source_ids)

    def lookup_cve_record(self, cve_id: str) -> dict[str, Any] | None:
        normalized = normalize_cve(cve_id)
        def _call(retriever: Retriever) -> dict[str, Any] | None:
            with connect(retriever.index.stores.structured_db, readonly=True) as db:
                return cve_lookup(db, normalized)
        return self._run_with_retriever(_call)

    def product_evidence(
        self,
        product: str,
        *,
        version: str | None = None,
        cve_id: str | None = None,
        ecosystem: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        validate_product(product, version=version, cve_id=cve_id, ecosystem=ecosystem, limit=limit)
        def _call(retriever: Retriever) -> dict[str, Any]:
            return product_evidence_for_stores(
                retriever.index.stores,
                product,
                version=version,
                cve_id=cve_id,
                ecosystem=ecosystem,
                limit=limit,
            )
        return self._run_with_retriever(_call)

    def related_evidence(
        self,
        identifier: str,
        *,
        depth: int = 1,
        limit: int = 25,
    ) -> dict[str, Any]:
        bounded_text(identifier, 'identifier', 256)
        bounded_integer(depth, 'depth', self.config.max_graph_depth)
        bounded_integer(limit, 'limit', self.config.max_graph_limit)
        def _call(retriever: Retriever) -> dict[str, Any]:
            return related_evidence_for_stores(
                retriever.index.stores,
                identifier,
                depth=depth,
                limit=limit,
            )
        return self._run_with_retriever(_call)

    def source_coverage(self) -> dict[str, Any]:
        return self._run_with_retriever(lambda r: coverage_for_stores(r.index.stores))

    def resolve(self, evidence: Evidence) -> bool:
        return self._run_with_retriever(lambda r: r.resolve(evidence))

    def health(self) -> dict[str, Any]:
        """Inspect service health, DB connectivity, resource bounds, and latency percentiles."""
        with self._lock:
            state = self._state
            retriever = self._retriever
            generation = self._generation
            manifest_hash = self._manifest_hash
            started_at = self._started_at
            uptime = (time.monotonic() - self._started_mono) if self._started_mono is not None and state == "ready" else 0.0
            startup_seconds = self._startup_seconds
            in_flight = self._in_flight
            total_requests = self._total_requests
            rejected_requests = self._rejected_requests
            error_requests = self._error_requests
            reload_count = self._reload_count
            samples = list(self._latencies_ms)

        db_ok = False
        vector_count = 0
        snapshot_count = 0
        if retriever is not None:
            vector_count = retriever.index.manifest["count"]
            snapshot_count = len(retriever.index.manifest["snapshots"])
            try:
                db_ok = check_stores_ready(retriever.index.stores)
            except Exception:
                db_ok = False

        rss_now = _current_rss_bytes()
        rss_peak = peak_rss()
        rss_ok = self.config.max_rss_bytes is None or (rss_now is not None and rss_now <= self.config.max_rss_bytes)
        healthy = state == "ready" and db_ok and rss_ok

        latency_summary: dict[str, Any] = {"samples": len(samples)}
        if samples:
            arr = np.asarray(samples, dtype=np.float64)
            latency_summary.update(
                {
                    "p50_ms": float(np.percentile(arr, 50)),
                    "p95_ms": float(np.percentile(arr, 95)),
                    "p99_ms": float(np.percentile(arr, 99)),
                    "mean_ms": float(np.mean(arr)),
                }
            )

        return {
            "healthy": healthy,
            "state": state,
            "dataset": self.config.dataset,
            "read_only": True,
            "offline": True,
            "database_ok": db_ok,
            "rss_within_limit": rss_ok,
            "reranker_status": self._reranker_status,
            "active_generation": generation,
            "manifest_hash": manifest_hash,
            "vector_count": vector_count,
            "snapshot_count": snapshot_count,
            "started_at": started_at,
            "startup_seconds": startup_seconds,
            "uptime_seconds": uptime,
            "limits": {
                "max_concurrent_requests": self.config.max_concurrent_requests,
                "request_timeout_seconds": self.config.request_timeout_seconds,
                "max_query_bytes": self.config.max_query_bytes,
                "max_top_k": self.config.max_top_k,
                "max_rss_bytes": self.config.max_rss_bytes,
                "max_graph_depth": self.config.max_graph_depth,
                "max_graph_limit": self.config.max_graph_limit,
            },
            "counters": {
                "in_flight": in_flight,
                "total_requests": total_requests,
                "rejected_requests": rejected_requests,
                "error_requests": error_requests,
                "reload_count": reload_count,
            },
            "memory": {
                "rss_bytes": rss_now,
                "peak_rss_bytes": rss_peak,
            },
            "latency": latency_summary,
            "store_bytes": disk_bytes(self._store_root / "data"),
        }
