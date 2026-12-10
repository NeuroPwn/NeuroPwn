"""Strictly-offline ingestion workflow for host-fetched authoritative archives and inventory estimation."""
from __future__ import annotations

import gzip
import io
import json
import shutil
import tarfile
import zipfile
from ..storage.ownership import serialized_writer
from defusedxml.ElementTree import ParseError
from defusedxml.common import DefusedXmlException
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator

from ..common import ROOT, atomic_json, digest, disk_bytes, file_digest, publish_blob, utcnow
from ..graph import build_evidence_graph, verify_graph_integrity
from ..normalize.adapters import (
    advisory_from_osv,
    attack_stix,
    capec_xml,
    cpe_dictionary_xml,
    cpe_match_stream,
    cve5,
    cve5_bulk_zip,
    cwe_catalog_version,
    cwe_xml,
    epss_csv,
    exploitdb_csv,
    nuclei_metadata,
    nvd2,
    nvd2_feed_stream,
    sanitize_community_reference,
)
from ..normalize.text import markdown
from ..retrieval.embedding import BGEEncoder, FixtureEncoder
from ..retrieval.index import build_index
from ..storage.database import connect, import_snapshot
from ..storage.descriptor import (
    DESCRIPTOR_FORMAT_V2,
    KNOWLEDGE_SOURCE_IDS,
    publish_knowledge_update,
    resolve_writer_state,
)
from .registry import Registry
from .safe import Budget, ResourceLimit, TransactionBudgetGuard, zip_members


def _bounded_gunzip(data: bytes, limit: int = 536870912) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        out = gz.read(limit + 1)
    if len(out) > limit:
        raise ResourceLimit("Gzip expansion limit exceeded")
    return out

PROFILES: dict[str, dict[str, Any]] = {
    "smoke": {
        "description": "Bounded development sample (<=3 CVE assertions per source, 20 CWE, 2 KEV, 40 docs/source).",
        "required_sources": ["cve", "nvd", "cwe", "kev", "asvs", "cheatsheets"],
        "optional_sources": [],
        "community_sources": [],
        "estimated_download_bytes": 33_554_432,
        "estimated_unpacked_bytes": 134_217_728,
        "estimated_db_index_bytes": 67_108_864,
    },
    "baseline": {
        "description": "Complete CWE + KEV + selected OWASP chapters + sample CVE/NVD assertions.",
        "required_sources": ["cwe", "kev", "asvs", "cheatsheets", "cve", "nvd"],
        "optional_sources": ["epss", "wstg"],
        "community_sources": [],
        "estimated_download_bytes": 67_108_864,
        "estimated_unpacked_bytes": 268_435_456,
        "estimated_db_index_bytes": 134_217_728,
    },
    "expanded-local": {
        "description": "Official 2018+ & KEV CVE/NVD feeds, CWE, KEV, EPSS, CPE Match, CAPEC, ATT&CK, OWASP ASVS/CheatSheets/WSTG.",
        "required_sources": ["cve", "nvd", "cwe", "kev", "epss", "asvs", "cheatsheets", "wstg", "capec", "attack"],
        "optional_sources": ["cpe_dict", "cpe_match"],
        "community_sources": [],
        "estimated_download_bytes": 1_610_612_736,
        "estimated_unpacked_bytes": 4_294_967_296,
        "estimated_db_index_bytes": 2_147_483_648,
    },
    "full-local": {
        "description": "Expanded official corpus plus reviewed OSV/GHSA ecosystem advisories and optional tier-2 community metadata.",
        "required_sources": [
            "cve",
            "nvd",
            "cwe",
            "kev",
            "epss",
            "cpe_dict",
            "cpe_match",
            "asvs",
            "cheatsheets",
            "wstg",
            "capec",
            "attack",
            "osv",
            "ghsa",
        ],
        "optional_sources": ["tool_docs"],
        "community_sources": ["exploitdb", "payloadsallthethings", "hacktricks", "nuclei_templates"],
        "estimated_download_bytes": 4_294_967_296,
        "estimated_unpacked_bytes": 10_737_418_240,
        "estimated_db_index_bytes": 5_368_709_120,
    },
}


def estimate_inventory(root: Path = ROOT, profile: str = "expanded-local") -> dict[str, Any]:
    """Compute disk capacity and budget fit estimates before host acquisition."""
    if profile not in PROFILES:
        raise ValueError(f"Unsupported profile: {profile}")
    spec = PROFILES[profile]
    limits = Registry().limits
    usage = shutil.disk_usage(root)
    managed_data = disk_bytes(root / "data")
    managed_models = disk_bytes(root / "models")
    current_used = managed_data + managed_models

    est_dl = int(spec["estimated_download_bytes"])
    est_tmp = int(spec["estimated_unpacked_bytes"])
    est_store = int(spec["estimated_db_index_bytes"])
    total_additional = est_dl + est_store
    peak_required = total_additional + est_tmp

    budget_dl_ok = est_dl <= int(limits["download_bytes"])
    budget_disk_ok = (current_used + peak_required) <= int(limits["disk_bytes"])
    free_space_ok = usage.free >= peak_required + (512 * 1024 * 1024)

    recommendations: list[str] = []
    if not budget_disk_ok:
        recommendations.append(
            f"Configured limits.disk_bytes ({limits['disk_bytes']}) is below projected total "
            f"({current_used + total_additional}); raise limits.disk_bytes cleanly or reduce source scope."
        )
    if not free_space_ok:
        recommendations.append(
            f"Free disk space ({usage.free} bytes) is tight for peak working requirement ({peak_required} bytes)."
        )

    return {
        "profile": profile,
        "description": spec["description"],
        "required_sources": spec["required_sources"],
        "optional_sources": spec["optional_sources"],
        "community_sources": spec["community_sources"],
        "estimates_are_approximations": True,
        "estimated_bytes": {
            "compressed_download": est_dl,
            "temporary_working_unpacked": est_tmp,
            "sqlite_index_and_graph": est_store,
            "projected_incremental_persistent": total_additional,
            "projected_peak_space_needed": peak_required,
        },
        "current_footprint_bytes": {
            "data": managed_data,
            "models": managed_models,
            "combined": current_used,
            "filesystem_free": usage.free,
            "filesystem_total": usage.total,
        },
        "configured_limits_bytes": {
            "download_bytes": int(limits["download_bytes"]),
            "disk_bytes": int(limits["disk_bytes"]),
        },
        "fits_configured_budget": bool(budget_dl_ok and budget_disk_ok),
        "fits_free_disk": free_space_ok,
        "recommendations": recommendations,
    }


def _active_kev_ids(db_path: Path) -> set[str]:
    if not db_path.exists():
        return set()
    with connect(db_path, readonly=True) as db:
        return {r[0] for r in db.execute("SELECT DISTINCT k.cve_id FROM kev k JOIN snapshots s ON s.id=k.snapshot_id WHERE s.active=1")}


def _verify_manifest_blob(root: Path, entry: dict[str, Any]) -> Path:
    rel = Path(entry["local_path"])
    blob = (root / rel).resolve()
    if not blob.is_relative_to(root.resolve()) or not blob.is_file():
        raise FileNotFoundError(f"Missing or out-of-workspace local blob: {entry['local_path']}")
    if not entry.get("sha256_local"):
        raise ValueError("Manifest requires local SHA-256")
    actual = file_digest(blob)
    if entry.get("sha256_local") and actual.lower() != entry["sha256_local"].lower():
        raise ValueError(f"Local SHA-256 mismatch for {entry['source_id']}: expected {entry['sha256_local']}, got {actual}")
    if entry.get("sha256_upstream") and actual.lower() != entry["sha256_upstream"].lower():
        raise ValueError(f"Upstream SHA-256 mismatch for {entry['source_id']}")
    return blob


def _unpack_to_blob(root: Path, path: Path, entry: dict[str, Any], budget: Budget, limit: int) -> Path:
    """Bounded streaming decompression; NVD metadata hashes UNCOMPRESSED bytes."""
    import hashlib
    import os
    import tempfile
    expected_size = entry.get("upstream_uncompressed_bytes")
    if expected_size is not None and int(expected_size) > limit:
        raise ResourceLimit("Declared uncompressed size exceeds configured archive budget")
    budget.check_disk(int(expected_size or limit))
    fd, temp_name = tempfile.mkstemp(prefix="unpack-", suffix=".part", dir=root / "data/raw")
    temp = Path(temp_name)
    count = 0
    hasher = hashlib.sha256()
    try:
        with gzip.open(path, "rb") as source, os.fdopen(fd, "wb") as target:
            while block := source.read(65536):
                count += len(block)
                if count > limit:
                    raise ResourceLimit("Gzip expansion exceeds configured budget")
                hasher.update(block)
                target.write(block)
            target.flush()
            os.fsync(target.fileno())
        actual = hasher.hexdigest()
        if expected_size is not None and count != int(expected_size):
            raise ValueError("Uncompressed upstream size mismatch")
        if entry.get("upstream_uncompressed_sha256") and actual != entry["upstream_uncompressed_sha256"]:
            raise ValueError("Uncompressed upstream SHA-256 mismatch")
        final = root / "data/raw" / actual
        if final.exists() and file_digest(final) == actual:
            return final
        os.replace(temp, final)
        return final
    finally:
        temp.unlink(missing_ok=True)


def _nvd2_cpe_items(source: Path | Any) -> Iterator[dict[str, Any]]:
    from ..normalize.adapters import stream_records

    for item in stream_records(source, "products.item"):
        cpe = item["cpe"]
        yield {
            "cpe_name_id": cpe["cpeNameId"],
            "cpe23_uri": cpe["cpeName"],
            "title": next((t["title"] for t in cpe.get("titles", []) if t.get("lang") == "en"), None),
            "deprecated": cpe.get("deprecated", False),
        }


def _parse_entry(root: Path, source: Any, entry: dict[str, Any], min_year: int, kev_ids: set[str], budget: Budget):
    """Return streaming iterables; never materialize complete CVE/NVD/EPSS/CPE populations."""
    from ..ingest.safe import VerifiedGzipStream, tar_gz_json_streams

    path = _verify_manifest_blob(root, entry)
    sid = source.source_id
    registry = Registry(root / "sources.yaml" if (root / "sources.yaml").exists() else ROOT / "sources.yaml")
    limit = source.effective_unpacked_limit(int(registry.limits["archive_unpacked_bytes"]))
    with path.open("rb") as stream:
        magic = stream.read(2)
    if sid in ("cpe_dict", "cpe_match") and magic == b"\x1f\x8b":
        if path.stat().st_size > source.size_limit:
            raise ResourceLimit("Local archive exceeds source size ceiling")
        if entry.get("format") == "nvd2-tar-gzip":
            streams = tar_gz_json_streams(
                path,
                limit=limit,
                expected_size=entry.get("upstream_uncompressed_bytes"),
                expected_sha256=entry.get("upstream_uncompressed_sha256"),
            )
            if sid == "cpe_match":
                def tar_matches():
                    seen = 0
                    for s in streams:
                        for row in cpe_match_stream(s, limit=5000000):
                            seen += 1
                            if seen > 5000000:
                                raise ResourceLimit("CPE match criteria ceiling; partial feed refused")
                            yield row
                return {"cpe_matches_rows": tar_matches()}
            def tar_cpes():
                seen = 0
                for s in streams:
                    for row in _nvd2_cpe_items(s):
                        seen += 1
                        if seen > 5000000:
                            raise ResourceLimit("CPE dictionary item ceiling; partial feed refused")
                        yield row
            return {"cpe_items": tar_cpes()}
        gz_stream = VerifiedGzipStream(
            path,
            limit=limit,
            expected_size=entry.get("upstream_uncompressed_bytes"),
            expected_sha256=entry.get("upstream_uncompressed_sha256"),
        )
        if sid == "cpe_match":
            return {"cpe_matches_rows": cpe_match_stream(gz_stream)}
        if entry.get("format") == "nvd2-gzip":
            return {"cpe_items": _nvd2_cpe_items(gz_stream)}
        return {"cpe_items": cpe_dictionary_xml(gz_stream, seconds=120)}
    if magic == b"\x1f\x8b":
        path = _unpack_to_blob(root, path, entry, budget, limit)
    if sid == "nvd":
        return {"records": nvd2_feed_stream(path, min_year=min_year, kev_ids=kev_ids)}
    if sid == "cpe_match":
        return {"cpe_matches_rows": cpe_match_stream(path)}
    if sid == "cpe_dict" and entry.get("format") == "nvd2-gzip":
        return {"cpe_items": _nvd2_cpe_items(path)}
    if sid == "epss":
        # The CSV parser is bounded to 128 MiB; tuples stream into bounded DB batches.
        if path.stat().st_size > 134217728: raise ResourceLimit("EPSS parser byte ceiling")
        return {"epss":epss_csv(path.read_bytes())}
    if sid == "cve":
        if path.stat().st_size > source.size_limit:
            raise ResourceLimit("Local CVE archive exceeds source size ceiling")
        return {"records": cve5_bulk_zip(path, min_year=min_year, kev_ids=kev_ids, max_unpacked_bytes=limit,
                                       max_member_bytes=int(registry.limits.get("cve_json_member_bytes", 8388608)))}
    if path.stat().st_size > min(source.size_limit, limit):
        raise ResourceLimit("Local artifact exceeds source/parser byte ceiling")
    data = path.read_bytes()
    if sid == "kev":
        return {"kev":json.loads(data).get("vulnerabilities",[])}
    if sid in ("cwe","capec"):
        def definitions():
            members=zip_members(data,limit) if magic==b"PK" else [("definitions.xml",data)]
            for name, content in members:
                if name.endswith(".xml"):
                    yield from (cwe_xml(content,"https://cwe.mitre.org/data/definitions/",limit=5000) if sid=="cwe" else capec_xml(content))
        return {"documents":definitions()}
    if sid == "attack": return {"documents":attack_stix(data)}
    if sid == "cpe_dict": return {"cpe_items":cpe_dictionary_xml(data)}
    if sid in ("asvs","cheatsheets","wstg","tool_docs","payloadsallthethings","hacktricks"):
        def documents():
            members=zip_members(data,limit) if magic==b"PK" else [("source.md",data)]
            for name,content in members:
                if name.endswith(".md"):
                    url=entry["source_url"] if magic!=b"PK" else entry["source_url"].rstrip("/")+"/"+name
                    for doc in markdown(content,url,trust_tier=source.trust_tier,document_version=entry["revision"]):
                        if sid=="wstg" and doc["section"].strip().lower() not in ("summary","test objectives","remediation"):
                            continue
                        yield doc
        return {"documents":documents()}
    if sid in ("osv","ghsa"):
        def advisories():
            members=zip_members(data,limit) if magic==b"PK" else [("record.json",data)]
            for name,content in members:
                if name.endswith(".json"):
                    value=json.loads(content)
                    if sid=="osv" and (not value.get("id", "").startswith("PYSEC-") or any(a.get("package",{}).get("ecosystem")!="PyPI" for a in value.get("affected",[]))):
                        raise PermissionError("Only reviewed PYSEC/PyPI OSV provenance is selected; other record licenses require review")
                    if sid=="ghsa" and not value.get("id", "").startswith("GHSA-"):
                        raise ValueError("GHSA source identity mismatch")
                    yield from advisory_from_osv(value,default_license="CC-BY-4.0")
        return {"advisories":advisories()}
    if sid=="exploitdb": return {"documents":exploitdb_csv(data)}
    if sid=="nuclei_templates": return {"documents":[nuclei_metadata(data.decode(),path.name,entry["source_url"])]}
    raise ValueError(f"Unsupported source format: {sid}")


@serialized_writer
def ingest_local_manifest_dir(root: Path, manifest_dir: Path, *, profile: str="baseline", min_year: int=2018,
                              rebuild_index: bool=True, include_community: bool=False,
                              allow_reviewed_opt_in: bool=False, dataset: str="official") -> dict[str, Any]:
    """Activate one atomic grouped snapshot/source. A failed source preserves its old view."""
    import itertools
    import time
    from urllib.parse import urlsplit
    started=time.perf_counter()
    if profile not in PROFILES: raise ValueError(f"Unsupported profile: {profile}")
    resolved=manifest_dir.resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_dir():
        raise ValueError("manifest_dir must be inside workspace root")
    registry=Registry(root/"sources.yaml" if (root/"sources.yaml").exists() else None)
    budget=Budget(root,0,int(registry.limits["disk_bytes"]))
    budget.reserve_bytes = 8*1024**3
    budget.check_disk()
    groups={}; errors={}; ingested={}; manifest_warnings={}
    for mf in sorted(resolved.glob("*.json")):
        if mf.stat().st_size>1048576: raise ResourceLimit("Manifest byte ceiling")
        payload=json.loads(mf.read_text(encoding="utf-8-sig"))
        if isinstance(payload, dict) and (
            payload.get("artifact_role") in ("metadata", "license")
            or {"snapshot_id", "sha256", "path", "artifacts"}.issubset(payload)
        ):
            # Normalized provenance output may share the historical input
            # directory. It must never override a newer acquisition manifest.
            continue
        entries=payload if isinstance(payload,list) else payload.get("artifacts",[payload])
        for entry in entries:
            if entry.get("artifact_role") in ("metadata","license"): continue
            sid=entry["source_id"]
            if sid not in registry.sources: raise ValueError(f"Unknown source: {sid}")
            src=registry.sources[sid]
            if src.license_review!="reviewed" or not src.license:
                errors[sid]="Registry license review required; manifest cannot self-approve"
                continue
            if not src.enabled and not allow_reviewed_opt_in:
                errors[sid]="Source disabled; explicit reviewed opt-in required"
                continue
            if src.trust_tier=="tier_2_community" and not include_community:
                errors[sid]="Community source requires explicit opt-in"
                continue
            url=urlsplit(entry.get("source_url",""))
            if url.scheme!="https" or url.hostname not in src.allowed_hosts or url.username or url.password:
                raise ValueError("Manifest source URL outside registered HTTPS hosts")
            # Integrity failures fail closed before any source views are changed.
            _verify_manifest_blob(root,entry)
            groups.setdefault(sid,{})[entry["sha256_local"]]=entry
    writer_state = resolve_writer_state(root)
    if writer_state["active_format"] == DESCRIPTOR_FORMAT_V2:
        resolved_v2 = writer_state["resolved"]
        s_db_v2 = resolved_v2["structured_db"]
        k_db_v2 = resolved_v2["knowledge_db"]
        g_db_v2 = resolved_v2["graph_db"]
        active_snaps_v2: dict[str, tuple[str, str]] = {}
        snap_ids_v2: dict[str, str] = {}
        with connect(s_db_v2, readonly=True) as sconn:
            for r in sconn.execute("SELECT id,source_id,revision,sha256 FROM snapshots WHERE active=1 AND status='ready'"):
                active_snaps_v2[r["source_id"]] = (r["revision"], r["sha256"])
                snap_ids_v2[r["source_id"]] = r["id"]
        with connect(k_db_v2, readonly=True) as kconn:
            for r in kconn.execute("SELECT id,source_id,revision,sha256 FROM snapshots WHERE active=1 AND status='ready'"):
                active_snaps_v2[r["source_id"]] = (r["revision"], r["sha256"])
                snap_ids_v2[r["source_id"]] = r["id"]

        planned: dict[str, dict[str, Any]] = {}
        for sid in sorted(groups, key=lambda k: (k != "kev", k)):
            entries = sorted(groups[sid].values(), key=lambda e: e["source_url"])
            src = replace(registry.sources[sid], enabled=True)
            bundle = {
                "format": 2,
                "source_id": sid,
                "profile": profile,
                "min_year": min_year,
                "artifacts": entries,
                "license": src.license,
                "license_url": src.license_url,
                "attribution": src.attribution,
            }
            if sid in ("osv", "ghsa"):
                bundle["normalizer_revision"] = "advisory-v2-merged-affected-branches"
            raw = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
            rev = digest(raw)
            planned[sid] = {"src": src, "entries": entries, "raw": raw, "rev": rev, "sha256": rev}

        changed_sids = [
            sid for sid in planned if active_snaps_v2.get(sid) != (planned[sid]["rev"], planned[sid]["sha256"])
        ]
        bad_struct = [sid for sid in changed_sids if sid not in KNOWLEDGE_SOURCE_IDS]
        if bad_struct:
            raise ValueError(
                f"Active generation uses Generation Descriptor V2; structured update for {sorted(bad_struct)} "
                "cannot use legacy monolithic ingest-local and must use publish_structured_update()."
            )
        if changed_sids and not rebuild_index:
            raise ValueError(
                "Active generation uses Generation Descriptor V2; knowledge updates require staging a V2 generation "
                "and cannot run with --no-build-index."
            )

        index_res: Any = None
        if not changed_sids:
            for sid in planned:
                ingested[sid] = {"snapshot_id": snap_ids_v2[sid], "reused": True}
            with connect(s_db_v2, readonly=True) as sconn, connect(g_db_v2, readonly=True) as gconn, connect(k_db_v2, readonly=True) as kconn:
                sqlite_ok = (
                    sconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    and not sconn.execute("PRAGMA foreign_key_check").fetchall()
                    and kconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    and not kconn.execute("PRAGMA foreign_key_check").fetchall()
                )
                graph = verify_graph_integrity(gconn)
                if k_db_v2 != g_db_v2:
                    k_graph = verify_graph_integrity(kconn)
                    graph = {**graph, "document_graph_valid": bool(k_graph.get("valid"))}
                if not graph.get("valid") or (k_db_v2 != g_db_v2 and not graph.get("document_graph_valid")):
                    raise ValueError("Graph validation failed")
            graph_reused = True
            index_res = {"generation": writer_state["active_generation"], "format": DESCRIPTOR_FORMAT_V2, "reused": True}
            active = set(active_snaps_v2)
            active_ids = dict(snap_ids_v2)
        else:
            kev_ids_v2 = _active_kev_ids(s_db_v2)
            enc_v2 = FixtureEncoder() if dataset == "fixtures" else BGEEncoder(root / "models/bge-small-en-v1.5")
            for sid in planned:
                if sid not in changed_sids:
                    ingested[sid] = {"snapshot_id": snap_ids_v2[sid], "reused": True}
            for sid in changed_sids:
                plan = planned[sid]
                src = plan["src"]
                entries = plan["entries"]
                budget.check_disk(len(plan["raw"]))
                try:
                    parsed_docs = [
                        doc
                        for entry in entries
                        for doc in _parse_entry(root, src, entry, min_year, kev_ids_v2, budget).get("documents", ())
                    ]
                    blob = publish_blob(root / "data/raw", plan["raw"])
                    manifest = {
                        "revision": plan["rev"],
                        "sha256": file_digest(blob),
                        "fetched_at": max(e["fetched_at"] for e in entries),
                        "path": blob.relative_to(root).as_posix(),
                        "kind": "official" if dataset == "official" else "fixture",
                    }
                    pub_res = publish_knowledge_update(
                        root,
                        enc_v2,
                        source=src,
                        manifest=manifest,
                        documents=parsed_docs,
                        activate=True,
                    )
                    index_res = pub_res
                    latest_state = resolve_writer_state(root)
                    latest_kdb = latest_state["resolved"]["knowledge_db"]
                    with connect(latest_kdb, readonly=True) as lkconn:
                        row = lkconn.execute(
                            "SELECT id,revision,sha256 FROM snapshots WHERE source_id=? AND active=1 AND status='ready'",
                            (sid,),
                        ).fetchone()
                    new_snap_id = str(row["id"])
                    snap_ids_v2[sid] = new_snap_id
                    active_snaps_v2[sid] = (str(row["revision"]), str(row["sha256"]))
                    ingested[sid] = {
                        "snapshot_id": new_snap_id,
                        "reused": False,
                        "generation": pub_res["generation"],
                        "format": DESCRIPTOR_FORMAT_V2,
                    }
                    try:
                        atomic_json(
                            root / "data/processed/manifests" / f"{new_snap_id}.json",
                            {
                                **manifest,
                                "artifact_role": "metadata",
                                "source_id": sid,
                                "snapshot_id": new_snap_id,
                                "license": src.license,
                                "trust_tier": src.trust_tier,
                                "artifacts": entries,
                            },
                        )
                    except OSError as exc:
                        manifest_warnings[sid] = f"Committed source; auxiliary manifest write failed: {exc}"
                except (
                    OSError,
                    ValueError,
                    KeyError,
                    RuntimeError,
                    zipfile.BadZipFile,
                    tarfile.TarError,
                    ParseError,
                    DefusedXmlException,
                ) as exc:
                    errors[sid] = f"{type(exc).__name__}: {exc}"
            latest_v2 = resolve_writer_state(root)["resolved"]
            with connect(latest_v2["structured_db"], readonly=True) as sconn, connect(
                latest_v2["graph_db"], readonly=True
            ) as gconn, connect(latest_v2["knowledge_db"], readonly=True) as kconn:
                sqlite_ok = (
                    sconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    and not sconn.execute("PRAGMA foreign_key_check").fetchall()
                    and kconn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    and not kconn.execute("PRAGMA foreign_key_check").fetchall()
                )
                graph = verify_graph_integrity(gconn)
                if latest_v2["knowledge_db"] != latest_v2["graph_db"]:
                    k_graph = verify_graph_integrity(kconn)
                    graph = {**graph, "document_graph_valid": bool(k_graph.get("valid"))}
                if not graph.get("valid") or (latest_v2["knowledge_db"] != latest_v2["graph_db"] and not graph.get("document_graph_valid")):
                    raise ValueError("Graph validation failed")
            graph_reused = False
            active = set(active_snaps_v2)
            active_ids = dict(snap_ids_v2)

        missing = sorted(set(PROFILES[profile]["required_sources"]) - active)
        projection_path = root / "reports/authoritative-projection-final.json"
        projection = json.loads(projection_path.read_text(encoding="utf-8")) if projection_path.exists() else {}
        projection_current = (
            projection.get("status") == "verified"
            and bool(projection.get("sources"))
            and all(row.get("snapshot_id") == active_ids.get(sid) for sid, row in projection.get("sources", {}).items())
        )
        report = {
            "ingested_at": utcnow(),
            "duration_seconds": time.perf_counter() - started,
            "profile": profile,
            "offline": True,
            "min_year_filter": min_year,
            "descriptor_format": DESCRIPTOR_FORMAT_V2,
            "ingested_sources": ingested,
            "skipped_or_blocked": errors,
            "missing_required_for_profile": missing,
            "profile_complete": not missing and not errors and not manifest_warnings and sqlite_ok and projection_current,
            "post_commit_manifest_warnings": manifest_warnings,
            "completeness_note": "Profile completeness additionally requires the separately verified authoritative projection evidence to match current source snapshots; source presence alone is insufficient.",
            "sqlite_integrity_ok": sqlite_ok,
            "graph": graph,
            "graph_reused": graph_reused,
            "index": index_res,
        }
        from ..evaluation import peak_rss

        report["process_peak_rss_bytes"] = peak_rss()
        atomic_json(root / "reports/offline-ingestion.json", report)
        return report

    db_path=root/"data/databases/intelligence.sqlite"
    kev_ids=_active_kev_ids(db_path)
    for sid in sorted(groups,key=lambda k:(k!="kev",k)):
        entries=sorted(groups[sid].values(),key=lambda e:e["source_url"])
        src=replace(registry.sources[sid],enabled=True)
        bundle={"format":2,"source_id":sid,"profile":profile,"min_year":min_year,"artifacts":entries,
                "license":src.license,"license_url":src.license_url,"attribution":src.attribution}
        if sid in ("osv","ghsa"):bundle["normalizer_revision"]="advisory-v2-merged-affected-branches"
        raw=json.dumps(bundle,sort_keys=True,separators=(",",":")).encode()
        budget.check_disk(len(raw))
        blob=publish_blob(root/"data/raw",raw)
        manifest={"revision":digest(raw),"sha256":file_digest(blob),"fetched_at":max(e["fetched_at"] for e in entries),
                  "path":blob.relative_to(root).as_posix(),"kind":"official" if dataset=="official" else "fixture"}
        try:
            def rows(kind):
                for entry in entries:
                    yield from _parse_entry(root,src,entry,min_year,kev_ids,budget).get(kind,())
            keys={"cve":"records","nvd":"records","kev":"kev","epss":"epss","cpe_dict":"cpe_items","cpe_match":"cpe_matches_rows","osv":"advisories","ghsa":"advisories"}
            kind=keys.get(sid,"documents")
            snap_res = import_snapshot(db_path, src, manifest, resource_check=TransactionBudgetGuard(budget), **{kind: rows(kind)})
            ingested[sid] = snap_res
            try:
                atomic_json(
                    root / "data/processed/manifests" / f"{snap_res['snapshot_id']}.json",
                    {
                        **manifest,
                        "artifact_role": "metadata",
                        "source_id": sid,
                        "snapshot_id": snap_res["snapshot_id"],
                        "license": src.license,
                        "trust_tier": src.trust_tier,
                        "artifacts": entries,
                    },
                )
            except OSError as exc:
                # The DB commit already succeeded. Do not misreport this as a
                # rolled-back source or conceal the missing auxiliary artifact.
                manifest_warnings[sid] = f"Committed source; auxiliary manifest write failed: {exc}"
            if sid == "kev":
                kev_ids = _active_kev_ids(db_path)
            budget.check_disk()
        except (OSError,ValueError,KeyError,RuntimeError,zipfile.BadZipFile,tarfile.TarError,ParseError,DefusedXmlException) as exc:
            errors[sid]=f"{type(exc).__name__}: {exc}"
    graph={}; sqlite_ok=False; graph_reused=False
    if db_path.exists():
        with connect(db_path) as db:
            db.execute('PRAGMA cache_size=-262144')  # bounded256MiB maintenance cache
            checkpoint_path=root/"data/processed/graph-checkpoint.json"
            identity={"snapshot_ids":[r[0] for r in db.execute("SELECT id FROM snapshots WHERE active=1 ORDER BY id")],
                      "implementation_sha256":file_digest(ROOT/"intelligence/graph.py")}
            prior=json.loads(checkpoint_path.read_text()) if checkpoint_path.exists() else {}
            graph_reused=prior.get("identity")==identity
            stats=prior.get("stats",{}) if graph_reused else build_evidence_graph(db)
            graph={**stats,**verify_graph_integrity(db)}
            if not graph["valid"]: raise ValueError("Graph validation failed")
            sqlite_ok=db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchall()
        atomic_json(checkpoint_path,{"at":utcnow(),"identity":identity,"stats":stats})
    index=None
    if rebuild_index and db_path.exists():
        enc=FixtureEncoder() if dataset=="fixtures" else BGEEncoder(root/"models/bge-small-en-v1.5")
        index=build_index(root,enc,"numpy-fixture" if dataset=="fixtures" else "faiss")
    with connect(db_path,readonly=True) as db:
        active={r[0] for r in db.execute("SELECT source_id FROM snapshots WHERE active=1 AND status='ready'")}
        active_ids={r['source_id']:r['id'] for r in db.execute("SELECT source_id,id FROM snapshots WHERE active=1 AND status='ready'")}
    missing=sorted(set(PROFILES[profile]["required_sources"])-active)
    projection_path=root/'reports/authoritative-projection-final.json'
    projection=json.loads(projection_path.read_text()) if projection_path.exists() else {}
    projection_current=(projection.get('status')=='verified' and bool(projection.get('sources'))
                        and all(row.get('snapshot_id')==active_ids.get(sid) for sid,row in projection.get('sources',{}).items()))
    report={"ingested_at":utcnow(),"duration_seconds":time.perf_counter()-started,"profile":profile,"offline":True,
            "min_year_filter":min_year,"ingested_sources":ingested,"skipped_or_blocked":errors,
            "missing_required_for_profile":missing,"profile_complete":not missing and not errors and not manifest_warnings and sqlite_ok and projection_current,
            "post_commit_manifest_warnings":manifest_warnings,
            "completeness_note":"Profile completeness additionally requires the separately verified authoritative projection evidence to match current source snapshots; source presence alone is insufficient.",
            "sqlite_integrity_ok":sqlite_ok,"graph":graph,"graph_reused":graph_reused,"index":index}
    from ..evaluation import peak_rss
    report["process_peak_rss_bytes"]=peak_rss()
    atomic_json(root/"reports/offline-ingestion.json",report)
    return report
