from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..common import ROOT, atomic_json, digest, publish_blob, utcnow
from ..normalize.adapters import raw_hash
from ..storage.database import import_snapshot
from .fixtures import load_fixture
from .registry import Registry

def sync_fixture(root: Path) -> dict[str, Any]:
    value = load_fixture()
    data = (ROOT / "tests/fixtures/corpus.json").read_bytes()
    sha = digest(data)
    path = publish_blob(root / 'data/raw',data)
    manifest = {"source_id": "fixture", "revision": value["revision"], "sha256": sha, "fetched_at": utcnow(), "path": path.relative_to(root).as_posix(), "kind": value["kind"], "original_url": Registry().approved("fixture").canonical_url, "license_url": Registry().approved("fixture").license_url}
    records = [{"id": r["id"], "status": r["status"], "description": r["description"], "source_record_id": r["source"], "raw_record_hash": raw_hash(r), "metrics": [{"scheme": "synthetic-test-score", "score": r["score"], "source": r["source"]}], "affected": [{"product": "synthetic-product", "version_scheme": "unsupported", "raw": {"fixture": True}}]} for r in value["records"]]
    docs = [{**d, "source_url": "https://example.invalid/fixtures/" + d["slug"], "external_id": "CWE-79" if d["slug"] == "cwe" else None} for d in value["documents"]]
    result = import_snapshot(root / "data/databases/intelligence.sqlite", Registry().approved("fixture"), manifest, records, docs)
    manifest.update(result)
    # Do not overwrite immutable acquisition metadata on identical import.
    manifest_path = root / "data/processed/manifests" / (result["snapshot_id"] + ".json")
    if not manifest_path.exists():
        atomic_json(manifest_path, manifest)
    return {**result, "kind": "synthetic-fixture"}
