from __future__ import annotations

import argparse
import json
import sys
import sqlite3
from pathlib import Path
from typing import Any

from ..common import ROOT, disk_bytes
from ..doctor import doctor
from ..graph import MAX_GRAPH_DEPTH, MAX_GRAPH_LIMIT, build_evidence_graph, get_related_evidence, verify_graph_integrity
from ..ingest.offline import PROFILES, estimate_inventory, ingest_local_manifest_dir
from ..normalize.applicability import query_product_evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only NeuroPwn evidence retrieval; fixture data is isolated")
    parser.add_argument("--dataset", choices=["official", "fixtures"], default="official")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor")
    sub.add_parser("status")

    inv = sub.add_parser("inventory", help="Estimate download, disk, and budget requirements for an acquisition profile")
    inv.add_argument("--profile", choices=list(PROFILES), default="expanded-local")

    sync = sub.add_parser("sync")
    sync.add_argument("--profile", choices=["fixtures", "smoke", "baseline"], default="smoke")
    sync.add_argument("--source", action="append", default=[])
    sync.add_argument("--model", action="store_true", help="Download explicitly approved official BGE artifacts")
    sync.add_argument("--refresh", action="store_true", help="Resolve current reviewed refs; retain prior accepted snapshots on failure")

    ingest_loc = sub.add_parser("ingest-local", help="Strictly offline parse/migrate/index/graph workflow over host-fetched manifests")
    ingest_loc.add_argument("--profile", choices=list(PROFILES), default="baseline")
    ingest_loc.add_argument("--manifest-dir", type=Path, default=Path("data/processed/host-fetch"))
    ingest_loc.add_argument("--min-year", type=int, default=2018)
    ingest_loc.add_argument("--no-build-index", action="store_true")
    ingest_loc.add_argument("--include-community", action="store_true")
    ingest_loc.add_argument("--allow-reviewed-opt-in", action="store_true")

    build = sub.add_parser("build-index")
    build.add_argument("--reuse-vectors",action="store_true",help="Structured-only metadata update; refuses changed document IDs/hashes")
    stage_v2 = sub.add_parser("stage-v2", help="Stage a bounded Path A Generation Descriptor V2 without changing active.json")
    stage_v2.add_argument("--source-generation", help="Existing immutable generation directory name (defaults to active)")
    stage_v2.add_argument("--activate", action="store_true", help="Atomically activate after staging (requires explicit authorization)")
    activate_cmd = sub.add_parser("activate-generation", help="Validate and atomically activate an existing V1 or V2 generation")
    activate_cmd.add_argument("--generation", required=True)
    activate_cmd.add_argument("--pointer-file", default="active.json")
    recover_cmd = sub.add_parser("recover-generation", help="Validate and atomically recover/rollback active pointer to target V1/V2 generation")
    recover_cmd.add_argument("--generation", required=True)
    recover_cmd.add_argument("--pointer-file", default="active.json")
    sub.add_parser("retention-status", help="Inspect Path A V2 storage retention, headroom, and reclaimable bytes")
    sub.add_parser("build-graph", help="Non-destructively migrate schema to v2 and rebuild the SQLite evidence graph")

    query = sub.add_parser("query")
    query.add_argument("--text", required=True)
    query.add_argument("--source", action="append")
    query.add_argument("--type", action="append")
    query.add_argument("--mode", choices=["fts", "semantic", "hybrid", "weighted_hybrid", "adaptive"], default="hybrid")
    query.add_argument("--trust-tier", action="append")
    query.add_argument("--top-k", type=int, default=5)
    query.add_argument("--rerank", action="store_true")

    cve = sub.add_parser("cve")
    cve.add_argument("--id", required=True)

    prod = sub.add_parser("product", help="Offline structured product applicability evidence lookup")
    prod.add_argument("--name", required=True)
    prod.add_argument("--version")
    prod.add_argument("--cve")
    prod.add_argument("--ecosystem")
    prod.add_argument("--limit", type=int, default=20)

    graph = sub.add_parser("graph", help="Offline bounded traversal of provenance-backed evidence graph")
    graph.add_argument("--id", required=True)
    graph.add_argument("--depth", type=int, default=1)
    graph.add_argument("--limit", type=int, default=25)

    evaluation = sub.add_parser("evaluate")
    evaluation.add_argument("--labels", type=Path, help="Frozen official held-out JSON within the workspace")

    serve = sub.add_parser("serve-mcp", help="Run persistent read-only JSON-RPC 2.0 MCP stdio service")
    serve.add_argument("--generation", help="Read an isolated immutable generation without changing active.json")
    serve.add_argument("--max-concurrent", type=int, default=8)
    serve.add_argument("--timeout", type=float, default=30.0, help="Request admission timeout in seconds")
    serve.add_argument("--startup-timeout", type=float, default=120.0, help="Separate model/index readiness timeout in seconds")

    args = parser.parse_args(argv)
    root = ROOT if args.dataset == "official" else ROOT / "data/fixture-workspace"
    try:
        result: Any
        if args.command == "query":
            from ..validation import validate_query
            validate_query(args.text, mode=args.mode, top_k=args.top_k, source_ids=args.source,
                           types=args.type, trust_tiers=args.trust_tier, rerank=args.rerank)
        if args.command == "serve-mcp":
            from ..mcp import ReadOnlyMCPServer
            from ..service import PersistentIntelligenceService, ServiceConfig

            service = PersistentIntelligenceService(
                ServiceConfig(
                    root=ROOT,
                    dataset=args.dataset,
                    generation=args.generation,
                    max_concurrent_requests=args.max_concurrent,
                    request_timeout_seconds=args.timeout,
                    startup_timeout_seconds=args.startup_timeout,
                )
            )
            service.start_background()
            try:
                ReadOnlyMCPServer(service).serve_stdio()
            finally:
                service.shutdown()
            return 0
        if args.command == "doctor":
            result = doctor(ROOT)
        elif args.command == "inventory":
            result = estimate_inventory(ROOT, profile=args.profile)
        elif args.command == "status":
            from ..storage.descriptor import resolve_active_database_paths

            db_path = root / "data/databases/intelligence.sqlite"
            active_path = root / "data/indexes/active.json"
            result = {
                "dataset": args.dataset,
                "database_exists": db_path.exists(),
                "active_index_exists": active_path.exists(),
                "managed_data_bytes": disk_bytes(ROOT / "data"),
                "model_bytes": disk_bytes(ROOT / "models"),
            }
            resolved = resolve_active_database_paths(root)
            s_db = resolved["structured_db"]
            k_db = resolved["knowledge_db"]
            g_db = resolved["graph_db"]
            if s_db.is_file():
                from ..storage.database import connect

                with connect(s_db, True) as db:
                    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    result["schema_version"] = db.execute("PRAGMA user_version").fetchone()[0]
                    result["cve_identities"] = db.execute("SELECT count(*) FROM cve").fetchone()[0]
                    if k_db == s_db:
                        result["active_documents"] = db.execute(
                            "SELECT count(*) FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1"
                        ).fetchone()[0]
                    result["active_snapshots"] = db.execute("SELECT count(*) FROM snapshots WHERE active=1").fetchone()[0]
                if k_db != s_db and k_db.is_file():
                    with connect(k_db, True) as kconn:
                        result["active_documents"] = kconn.execute(
                            "SELECT count(*) FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1"
                        ).fetchone()[0]
                if g_db.is_file():
                    with connect(g_db, True) as gconn:
                        gtables = {r[0] for r in gconn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "graph_nodes" in gtables:
                            result["graph_nodes"] = gconn.execute("SELECT count(*) FROM graph_nodes").fetchone()[0]
                            result["graph_edges"] = gconn.execute("SELECT count(*) FROM graph_edges").fetchone()[0]
            if resolved["manifest"] is not None:
                manifest = resolved["manifest"]
                result["active_generation"] = resolved["generation"]
                result["descriptor_format"] = resolved["format"]
                result["index_backend"] = manifest["backend"]
                result["index_vectors"] = manifest["count"]
        elif args.command == "stage-v2":
            from ..retrieval.embedding import BGEEncoder, FixtureEncoder
            from ..storage.descriptor import stage_v2_adoption

            encoder = FixtureEncoder() if args.dataset == "fixtures" else BGEEncoder(ROOT / "models/bge-small-en-v1.5")
            result = stage_v2_adoption(
                root,
                source_generation=args.source_generation,
                encoder=encoder,
                publication_state="published" if args.activate else "staged",
                activate=args.activate,
            )
        elif args.command in ("activate-generation", "recover-generation"):
            from ..retrieval.embedding import BGEEncoder, FixtureEncoder
            from ..storage.descriptor import activate_generation, recover_generation

            encoder = FixtureEncoder() if args.dataset == "fixtures" else BGEEncoder(ROOT / "models/bge-small-en-v1.5")
            fn = activate_generation if args.command == "activate-generation" else recover_generation
            result = fn(root, args.generation, encoder=encoder, pointer_file=args.pointer_file)
        elif args.command == "sync":
            if args.profile == "fixtures":
                if args.dataset != "fixtures" or args.source or args.model or args.refresh:
                    raise ValueError("Use --dataset fixtures sync --profile fixtures; never mix fixture and official stores")
                from ..ingest.local import sync_fixture

                result = sync_fixture(root)
            else:
                if args.dataset != "official":
                    raise ValueError("Official sync requires --dataset official")
                from ..ingest.official import sync_official

                result = sync_official(root, args.source, args.model, args.refresh, args.profile)
        elif args.command == "ingest-local":
            manifest_dir = args.manifest_dir if args.manifest_dir.is_absolute() else (ROOT / args.manifest_dir)
            result = ingest_local_manifest_dir(
                root,
                manifest_dir,
                profile=args.profile,
                min_year=args.min_year,
                rebuild_index=not args.no_build_index,
                include_community=args.include_community,
                allow_reviewed_opt_in=args.allow_reviewed_opt_in,
                dataset=args.dataset,
            )
        elif args.command == "build-graph":
            from ..storage.database import connect
            from ..storage.descriptor import DESCRIPTOR_FORMAT_V2, resolve_writer_state

            writer_state = resolve_writer_state(root)
            if writer_state["active_format"] == DESCRIPTOR_FORMAT_V2 or writer_state["root_retired"]:
                raise ValueError(
                    "Active generation uses Generation Descriptor V2 (or retired root DB); "
                    "build-graph refuses mutating retired or split stores directly."
                )
            db_path = root / "data/databases/intelligence.sqlite"
            if not db_path.is_file():
                raise FileNotFoundError(f"Root database not found: {db_path}")
            with connect(db_path) as db:
                stats = build_evidence_graph(db)
                check = verify_graph_integrity(db)
            result = {**stats, **check}
        elif args.command == "cve":
            import uuid

            from ..common import digest, utcnow
            from ..retrieval.query import QueryResponse, _cve_evidence_state
            from ..storage.database import connect, cve_lookup
            from ..storage.descriptor import resolve_active_database_paths

            cve_norm = args.id.strip().upper()
            resolved = resolve_active_database_paths(root)
            generation_name = str(resolved["generation"])
            db_path = resolved["structured_db"]
            with connect(db_path, True) as db:
                snaps = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id,source_id,revision,sha256,kind FROM snapshots WHERE active=1 AND status='ready' ORDER BY id"
                    )
                ]
                record = cve_lookup(db, cve_norm)
            resp = QueryResponse(
                uuid.uuid4().hex,
                "no_evidence",
                digest(str(snaps)),
                utcnow(),
                limitations=[
                    "Retrieved evidence does not confirm exposure. Independent verification is required.",
                    "RRF ranks are not probabilities.",
                ],
                evidence_state="no_evidence",
                routing={"requested_mode": "exact_cve", "query_type": "exact_cve", "effective_mode": "exact_cve"},
                scope={
                    "contract_version": "1.1",
                    "retrieval_scope": "local_snapshot",
                    "index_generation": generation_name,
                    "available_snapshot_sources": sorted({s["source_id"] for s in snaps}),
                    "requested_filters": {"source_ids": [], "types": [], "trust_tiers": []},
                    "requested_top_k": 1,
                    "external_research_performed": False,
                    "evidence_domain": "structured_cve",
                },
            )
            if record is not None:
                state, state_notes = _cve_evidence_state(record)
                resp.vulnerability = record
                resp.status = "ok"
                resp.evidence_state = state
                resp.limitations.extend(record["limitations"])
                resp.limitations.extend(state_notes)
                resp.sufficiency = {
                    "reason": "exact_cve_match",
                    "assertions": len(record["assertions"]),
                    "kev_status": record["kev"]["status"],
                }
            else:
                resp.evidence_state = "unknown_identifier"
                resp.sufficiency = {"reason": "unknown_cve", "identifier": cve_norm}
                resp.limitations.append(f"No authoritative local evidence found for {cve_norm}.")
            result = resp.to_dict()
        elif args.command == "product":
            from ..storage.database import connect
            from ..storage.descriptor import resolve_active_database_paths

            from ..validation import validate_product
            validate_product(args.name, version=args.version, cve_id=args.cve, ecosystem=args.ecosystem, limit=args.limit)
            resolved = resolve_active_database_paths(root)
            s_db = resolved["structured_db"]
            g_db = resolved["graph_db"]
            if g_db == s_db:
                with connect(s_db, True) as db:
                    result = query_product_evidence(
                        db, args.name, version=args.version, cve_id=args.cve, ecosystem=args.ecosystem, limit=args.limit
                    )
            else:
                with connect(s_db, True) as db, connect(g_db, True) as gdb:
                    result = query_product_evidence(
                        db,
                        args.name,
                        version=args.version,
                        cve_id=args.cve,
                        ecosystem=args.ecosystem,
                        limit=args.limit,
                        graph_db=gdb,
                    )
        elif args.command == "graph":
            from ..storage.database import connect
            from ..storage.descriptor import resolve_active_database_paths

            from ..validation import bounded_text
            bounded_text(args.id, "identifier", 256)
            if not 1 <= args.depth <= MAX_GRAPH_DEPTH or not 1 <= args.limit <= MAX_GRAPH_LIMIT:
                raise ValueError("Graph depth/limit out of bounds")
            resolved = resolve_active_database_paths(root)
            g_db = resolved["graph_db"]
            k_db = resolved["knowledge_db"]
            if k_db == g_db:
                with connect(g_db, True) as db:
                    result = get_related_evidence(db, args.id, depth=args.depth, limit=args.limit)
            else:
                with connect(g_db, True) as db, connect(k_db, True) as kdb:
                    result = get_related_evidence(db, args.id, depth=args.depth, limit=args.limit, knowledge_db=kdb)
        elif args.command == "retention-status":
            from ..storage.descriptor import inspect_storage_retention

            result = inspect_storage_retention(root)
        else:
            from ..retrieval.embedding import BGEEncoder, FixtureEncoder

            encoder = FixtureEncoder() if args.dataset == "fixtures" else BGEEncoder(ROOT / "models/bge-small-en-v1.5")
            if args.command == "build-index":
                from ..retrieval.index import build_index, refresh_metadata

                result = refresh_metadata(root,encoder) if args.reuse_vectors else build_index(root, encoder, "numpy-fixture" if args.dataset == "fixtures" else "faiss")
            else:
                from ..retrieval.index import Index
                from ..retrieval.query import RetrievalConfig, Retriever
                from ..retrieval.reranker import try_load_reranker

                idx = Index.active(root, encoder)
                try:
                    reranker = None
                    if args.command == "query" and args.rerank:
                        reranker, _ = try_load_reranker(ROOT / "models/ms-marco-MiniLM-L6-v2")
                    retriever = Retriever(
                        idx, RetrievalConfig(reranker=reranker, rerank=bool(args.command == "query" and args.rerank))
                    )
                    if args.command == "evaluate":
                        from ..evaluation import evaluate

                        labels = args.labels.resolve() if args.labels else None
                        if labels and (not labels.is_relative_to(ROOT) or labels.suffix != ".json"):
                            raise ValueError("Evaluation labels must be a JSON file within the project")
                        result = evaluate(root, retriever, labels_path=labels)
                    else:
                        result = retriever.query(
                            args.text,
                            args.source,
                            args.type,
                            args.mode,
                            top_k=args.top_k,
                            trust_tiers=getattr(args, "trust_tier", None),
                            rerank=args.rerank,
                        ).to_dict()
                finally:
                    idx.close()

        print(json.dumps(result, indent=2, ensure_ascii=True))
        if args.command == "ingest-local" and result.get("skipped_or_blocked"):
            return 2
        if args.command == "sync" and isinstance(result, dict) and result.get("status") == "partial":
            return 2
        if args.command == "evaluate" and not result.get("fixture_gate_passed") and not result.get("production_acceptance"):
            return 2
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, ImportError, sqlite3.Error) as exc:
        # Exceptions contain categories, never credentials, arbitrary file contents or query data.
        print(json.dumps({"status": "blocked", "error_type": type(exc).__name__, "message": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2
