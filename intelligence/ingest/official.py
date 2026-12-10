"""Registry-only, pinned, restartable acquisition. No caller-supplied URLs."""
from __future__ import annotations

import json
import re
import shutil
import time
from ..storage.ownership import serialized_writer
from http.client import HTTPException
from itertools import zip_longest
from defusedxml.ElementTree import ParseError
from zipfile import BadZipFile
from defusedxml.common import DefusedXmlException
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin

from ..common import atomic_json, digest, file_digest, publish_blob, utcnow
from ..normalize.adapters import cve5, cwe_catalog_version, cwe_xml, nvd2, stream_records
from ..normalize.text import markdown
from ..storage.database import connect, import_snapshot
from .registry import Registry, Source
from .safe import Budget, Downloader, ResourceLimit, TransactionBudgetGuard, nvd_uncompress, zip_members

PLANS: dict[str, dict[str, Any]] = {
    "cve": {"repo":"CVEProject/cvelistV5", "ref":"main", "files":["cves/2021/44xxx/CVE-2021-44228.json", "cves/2021/45xxx/CVE-2021-45046.json", "cves/2020/20xxx/CVE-2020-20145.json"], "terms":"https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/views/Legal/TermsOfUse.vue"},
    "cheatsheets": {"repo":"OWASP/CheatSheetSeries", "ref":"master", "files":["cheatsheets/Session_Management_Cheat_Sheet.md", "cheatsheets/Password_Storage_Cheat_Sheet.md", "cheatsheets/Authorization_Cheat_Sheet.md"], "terms":"LICENSE.md"},
    "asvs": {"repo":"OWASP/ASVS", "ref":"v5.0.0", "files":["5.0/en/0x15-V6-Authentication.md", "5.0/en/0x16-V7-Session-Management.md", "5.0/en/0x17-V8-Authorization.md"], "terms":"LICENSE.md"},
    "kev": {"repo":"cisagov/kev-data", "ref":None, "files":["known_exploited_vulnerabilities.json"], "terms":"LICENSE"},
    "wstg": {"repo":"OWASP/wstg", "ref":"v4.2", "files":["document/2-Introduction/README.md"], "terms":"LICENSE.txt"},
}
CWE_SMOKE_IDS = {"CWE-20", "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-200", "CWE-287", "CWE-306", "CWE-307", "CWE-327", "CWE-330", "CWE-352", "CWE-400", "CWE-434", "CWE-502", "CWE-614", "CWE-798", "CWE-862", "CWE-863", "CWE-918"}
SOURCE_ERRORS = (OSError,ValueError,KeyError,RuntimeError,ImportError,BadZipFile,ParseError,DefusedXmlException,HTTPException)

class Acquisition:
    def __init__(self, root: Path, downloader: Downloader) -> None:
        self.root, self.downloader = root, downloader
        self.cache_dir = root / "data/processed/acquisition"

    def get(self, source: Source, url: str, refresh: bool = False) -> dict[str, Any]:
        cache = self.cache_dir / (digest(url) + ".json")
        if cache.exists() and not refresh:
            entry = json.loads(cache.read_text(encoding="utf-8"))
            path = self.root / entry["path"]
            if path.is_file() and file_digest(path) == entry["sha256"]:
                return entry
        entry = self.downloader.fetch(source, url)
        atomic_json(cache, entry)
        return entry

    def data(self, entry: dict[str, Any]) -> bytes:
        data = (self.root / entry["path"]).read_bytes()
        if digest(data) != entry["sha256"]:
            raise ValueError("Raw acquisition hash mismatch")
        return data

    def json(self, source: Source, url: str, refresh: bool = False) -> dict[str, Any]:
        return json.loads(self.data(self.get(source, url, refresh)))

    def source(self, source: Source, max_documents: int = 100, max_records: int = 100, refresh: bool = False, profile: str = "smoke") -> dict[str, Any]:
        terms = None
        entries = []
        records, documents, kev = [], [], []
        document_groups = []
        if source.source_id in PLANS:
            plan = PLANS[source.source_id]
            # Persist resolved immutable revision before content acquisition. Restart uses it.
            lock_path = self.root / "data/processed/pins" / (source.source_id + ".json")
            previous_pin = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.exists() else None
            resolved_ref = source.revision or plan["ref"]
            if not resolved_ref:
                resolved_ref = previous_pin.get("ref") if previous_pin and not refresh else self.json(source, f"https://api.github.com/repos/{plan['repo']}", refresh=refresh)["default_branch"]
            if previous_pin and not refresh:
                revision = previous_pin["revision"]
            else:
                revision = self.json(source, f"https://api.github.com/repos/{plan['repo']}/commits/{quote(resolved_ref,safe='')}", refresh=refresh)["sha"]
                if not re.fullmatch(r"[0-9a-f]{40}", revision):
                    raise ValueError("Unpinned GitHub revision")
                # A pending pin survives interruption, while the accepted cursor moves only
                # after successful import. Refresh failure cannot replace the previous pin.
                pending = lock_path.with_name(source.source_id + "-pending.json")
                if not refresh and pending.exists():
                    revision = json.loads(pending.read_text(encoding="utf-8"))["revision"]
                atomic_json(pending, {"revision":revision, "resolved_at":utcnow(), "ref":resolved_ref})
            base = f"https://raw.githubusercontent.com/{plan['repo']}/{revision}/"
            terms_url = plan["terms"] if plan["terms"].startswith("https:") else base + plan["terms"]
            terms = self.get(source, terms_url)
            files = plan.get("files")
            if files is None:
                tree = self.json(source, f"https://api.github.com/repos/{plan['repo']}/git/trees/{revision}?recursive=1")
                if tree.get("truncated"):
                    raise ValueError("Repository tree truncated")
                files = sorted(item["path"] for item in tree["tree"] if item["type"] == "blob" and item["path"].startswith(plan["select_tree"]) and item["path"].endswith(".md"))[:5]
                if not files:
                    raise ValueError("No reviewed conceptual Markdown paths in pinned tree")
            for name in files:
                if ".." in Path(name).parts or name.startswith("/"):
                    raise ValueError("Unsafe source path")
                entry = self.get(source, base + name)
                entries.append(entry)
                data = self.data(entry)
                if source.parser == "cve5":
                    records.extend(cve5(json.loads(data)))
                elif source.parser == "kev":
                    payload = json.loads(data)
                    if profile == "baseline":
                        kev.extend(payload["vulnerabilities"][:max_records])
                    else:
                        # KEV is small but only selected IDs enter smoke DB; count is explicitly recorded.
                        kev.extend(r for r in payload["vulnerabilities"] if r["cveID"] in ("CVE-2021-44228", "CVE-2021-45046"))
                else:
                    group = list(markdown(data, f"https://github.com/{plan['repo']}/blob/{revision}/{name}"))
                    document_groups.append(group)
            # Bound sections across every selected file rather than allowing the
            # first long cheat sheet to consume the entire document selection.
            if document_groups:
                documents = [doc for row in zip_longest(*document_groups) for doc in row if doc is not None]
        elif source.source_id == "cwe":
            terms = self.get(source, source.license_url)
            page = self.get(source, source.canonical_url, refresh=refresh)
            html = self.data(page).decode("utf-8")
            matches = re.findall(r'''href=["']([^"']*cwec_v[0-9.]+\.xml\.zip)["']''', html)
            if not matches:
                matches = re.findall(r'''href=["']([^"']*cwec_latest\.xml\.zip)["']''', html)
            if not matches:
                raise ValueError("No official CWE XML archive link found")
            url = urljoin(source.canonical_url, matches[0])
            entry = self.get(source, url, refresh=refresh and "latest" in url)
            entries.append(entry)
            revision = None
            for name, data in zip_members(self.data(entry), 134217728):
                if name.endswith(".xml"):
                    revision = cwe_catalog_version(data)
                    if profile == "baseline":
                        documents.extend(cwe_xml(data, "https://cwe.mitre.org/data/definitions/", limit=max_documents, selected_ids=None))
                    else:
                        documents.extend(cwe_xml(data, "https://cwe.mitre.org/data/definitions/", limit=min(20,max_documents), selected_ids=CWE_SMOKE_IDS))
            if revision is None:
                raise ValueError("CWE archive has no versioned XML catalog")
        elif source.source_id == "nvd" and source.update_policy == "exact-api-records":
            # API is used for the bounded exact-record selection rather than
            # downloading a full yearly feed to retain only three records.
            terms = self.get(source, source.license_url)
            shell = self.data(terms).decode("utf-8")
            asset = re.search(r"main-[A-Za-z0-9]+\.js",shell)
            if not asset:
                raise ValueError("NVD policy layout changed; review terms before ingestion")
            policy = self.get(source,"https://nvd.nist.gov/"+asset[0])
            policy_text = self.data(policy).decode("utf-8")
            if "nvd-terms-of-use-component" not in policy_text or "Modification or False Representation" not in policy_text:
                raise ValueError("Reviewed NVD terms not present in official policy asset")
            terms = {**terms,"policy_asset":policy,"notice":source.attribution,"javascript_executed":False}
            for cve_id in ("CVE-2021-44228","CVE-2021-45046","CVE-2020-20145"):
                entry = self.get(source,"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="+cve_id,refresh=refresh)
                entries.append(entry)
                response = json.loads(self.data(entry))
                for item in response.get("vulnerabilities",[]):
                    record = nvd2(item)
                    if record["id"] != cve_id:
                        raise ValueError("NVD exact query returned another identifier")
                    records.append(record)
            revision = digest(json.dumps([(r["id"],r["raw_record_hash"]) for r in records],sort_keys=True))
        elif source.source_id == "nvd":
            terms = self.get(source, source.license_url)
            meta_url = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.meta"
            meta = self.get(source, meta_url, refresh=True)
            meta_text = self.data(meta).decode()
            revision = meta["sha256"]
            # Content address on metadata prevents stale cache from serving a changed feed.
            entry = self.get(source, meta_url.replace(".meta", ".json.gz"), refresh=not (self.root / "data/processed/pins" / ("nvd-"+revision+".json")).exists())
            raw = nvd_uncompress(self.data(entry), meta_text, 134217728)
            self.downloader.budget.check_disk(len(raw))
            raw_path = publish_blob(self.root / 'data/raw',raw)
            for item in stream_records(raw_path, "vulnerabilities.item"):
                records.append(nvd2(item))
                if len(records) >= max_records:
                    break
            entries.extend([meta,entry])
            atomic_json(self.root / "data/processed/pins" / ("nvd-"+revision+".json"), {"meta":meta["sha256"], "feed":entry["sha256"]})
        else:
            raise ValueError("Source not selected for smoke ingestion; optional ecosystems require explicit per-source license plans")
        if len(records) > max_records or len(kev) > max_records:
            raise ResourceLimit("Normalization count exceeded; previous snapshot retained")
        excluded_count = max(0,len(documents)-max_documents)
        documents = documents[:max_documents]
        adapter_rev = "official-v5-baseline" if profile == "baseline" else "official-v4-balanced-sections"
        bundle = {"source_id":source.source_id, "revision":revision, "entries":entries, "terms":terms, "kind":"official", "attribution":source.attribution, "license":source.license, "license_url":source.license_url, "selected_documents":len(documents), "excluded_by_smoke_selection":excluded_count, "adapter_revision":adapter_rev, "profile":profile}
        bundle_data = json.dumps(bundle, sort_keys=True).encode()
        bundle_hash = digest(bundle_data)
        self.downloader.budget.check_disk(len(bundle_data))
        bundle_path = publish_blob(self.root / 'data/raw',bundle_data)
        manifest = {**bundle, "sha256":bundle_hash, "fetched_at":utcnow(), "path":bundle_path.relative_to(self.root).as_posix()}
        result = import_snapshot(self.root / "data/databases/intelligence.sqlite", source, manifest, records, documents, kev, resource_check=TransactionBudgetGuard(self.downloader.budget))
        if source.source_id in PLANS:
            atomic_json(lock_path, {"revision":revision, "resolved_at":utcnow(), "ref":resolved_ref})
            lock_path.with_name(source.source_id + "-pending.json").unlink(missing_ok=True)
        manifest.update(result)
        manifest_path = self.root / "data/processed/manifests" / (result["snapshot_id"] + ".json")
        if not manifest_path.exists():
            atomic_json(manifest_path, manifest)
        return {**result, "records":len(records), "documents":len(documents), "revision":revision, "raw_bytes":sum(e["size"] for e in entries), "kev_records":len(kev), "update_mode":"incremental-selected-snapshot" if refresh else ("baseline-snapshot" if profile == "baseline" else "pinned-selected-baseline")}

def sync_model(acquisition: Acquisition) -> dict[str, Any]:
    source = Source("bge-model", True, "https://huggingface.co/BAAI/bge-small-en-v1.5", ["huggingface.co", "cas-server.xethub.hf.co", "cas-server.xethub-eu.hf.co", "transfer.xethub.hf.co", "transfer.xethub-eu.hf.co", "us.aws.cdn.hf.co", "us.gcp.cdn.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co", "cas-bridge.xethub.hf.co"], None, "https://huggingface.co/BAAI/bge-small-en-v1.5/blob/main/README.md", "reviewed", "MIT", "BAAI BGE authors; retain model card and license", 157286400, "safetensors", "pinned-revision-local-only")
    destination = acquisition.root / "models/bge-small-en-v1.5"
    if (destination / "manifest.json").exists():
        from ..retrieval.embedding import BGEEncoder
        encoder = BGEEncoder(destination)
        return {"status":"cached", "revision":encoder.metadata["revision"]}
    pin_path = acquisition.root / "data/processed/pins/bge-model.json"
    if pin_path.exists():
        metadata = json.loads(pin_path.read_text())
    else:
        metadata = acquisition.json(source, source.canonical_url.replace("huggingface.co/", "huggingface.co/api/models/"))
        if not re.fullmatch(r"[0-9a-f]{40}", metadata["sha"]):
            raise ValueError("Unpinned model revision")
        if metadata.get("cardData", {}).get("license") != "mit":
            raise PermissionError("Model license not recognized")
        atomic_json(pin_path, metadata)
    revision = metadata["sha"]
    names = {item["rfilename"] for item in metadata["siblings"]}
    required = ["config.json", "tokenizer_config.json", "special_tokens_map.json", "tokenizer.json", "vocab.txt", "model.safetensors", "README.md"]
    if not set(required).issubset(names):
        raise ValueError("Reviewed model layout changed")
    stage = acquisition.root / "models" / (".bge-stage-" + revision)
    stage.mkdir(parents=True, exist_ok=True)
    hashes = {}
    before = acquisition.downloader.budget.downloaded
    for name in required:
        entry = acquisition.get(source, f"{source.canonical_url}/resolve/{revision}/{name}")
        if acquisition.downloader.budget.downloaded - before > 600 * 1024 * 1024:
            raise ResourceLimit("Separate model download budget exceeded")
        target = stage / name
        if not target.exists() or digest(target.read_bytes()) != entry["sha256"]:
            acquisition.downloader.budget.check_disk(entry["size"])
            shutil.copyfile(acquisition.root / entry["path"], target)
        hashes[name] = entry["sha256"]
    atomic_json(stage / "manifest.json", {"model":"BAAI/bge-small-en-v1.5", "revision":revision, "license":"MIT", "files":hashes, "source":source.canonical_url, "fetched_at":utcnow()})
    from ..retrieval.embedding import BGEEncoder
    BGEEncoder(stage)
    stage.replace(destination)
    return {"status":"ready", "revision":revision, "files":hashes}

@serialized_writer
def sync_official(root: Path, selected: list[str], model: bool = False, refresh: bool = False, profile: str = "smoke") -> dict[str, Any]:
    if profile not in ("smoke", "baseline"):
        raise ValueError("Unsupported official sync profile")
    from ..storage.descriptor import DESCRIPTOR_FORMAT_V2, resolve_writer_state

    writer_state = resolve_writer_state(root)
    if writer_state["active_format"] == DESCRIPTOR_FORMAT_V2 or writer_state["root_retired"]:
        raise ValueError(
            "Active generation uses Generation Descriptor V2 (or retired root DB); "
            "legacy root writer sync_official() is blocked to prevent split-brain or V1 downgrade."
        )
    registry = Registry()
    selected = selected or ["cve", "cwe", "asvs", "cheatsheets", "kev", "nvd"]
    download_cap = registry.limits["download_bytes"] if profile == "baseline" else registry.limits["smoke_download_bytes"]
    max_docs_cap = 5000 if profile == "baseline" else registry.limits["max_documents"]
    max_cves_cap = 10000 if profile == "baseline" else registry.limits["max_cves"]
    per_source_docs = 5000 if profile == "baseline" else 40
    budget = Budget(root, download_cap, registry.limits["disk_bytes"])
    budget.reserve_bytes = 8*1024**3
    acquisition = Acquisition(root, Downloader(budget))
    result: dict[str, Any] = {"profile":profile, "kind":"official", "started_at":utcnow(), "sources":{}, "blockers":[], "official_records":0, "official_documents":0}
    for source_id in dict.fromkeys(selected):
        started = time.perf_counter()
        try:
            source = registry.approved(source_id)
            if source_id == "fixture":
                raise PermissionError("Fixtures forbidden in official store")
            doc_budget = min(per_source_docs, max(0, max_docs_cap - result["official_documents"]))
            rec_budget = max(0, max_cves_cap - result["official_records"])
            if profile == "baseline":
                imported = acquisition.source(source, doc_budget, rec_budget, refresh=refresh, profile="baseline")
            else:
                imported = acquisition.source(source, doc_budget, rec_budget, refresh=refresh) if refresh else acquisition.source(source, doc_budget, rec_budget)
            result["sources"][source_id] = {"status":"ready", **imported, "seconds":time.perf_counter()-started}
            result["official_records"] += imported.get("records",0)
            result["official_documents"] += imported.get("documents",0)
        except SOURCE_ERRORS as error:
            result["sources"][source_id] = {"status":"blocked", "category":type(error).__name__, "message":str(error), "seconds":time.perf_counter()-started}
            result["blockers"].append(source_id)
            if source_id in registry.sources and source_id != "fixture":
                source = registry.sources[source_id]
                with connect(root / "data/databases/intelligence.sqlite") as db:
                    db.execute("INSERT OR IGNORE INTO sources VALUES(?,?,?,?)", (source_id,source.canonical_url,source.license_url,source.license_review))
                    db.execute("INSERT INTO sync_state VALUES(?,NULL,NULL,'blocked') ON CONFLICT(source_id) DO UPDATE SET status='blocked'", (source_id,))
        atomic_json(root / "reports/M5-acquisition.json", result)
    if model:
        # Separate capped model allowance, no expansion of source smoke budget.
        model_acquisition = Acquisition(root, Downloader(Budget(root, 600*1024*1024, registry.limits["disk_bytes"])))
        try:
            result["model"] = sync_model(model_acquisition)
        except SOURCE_ERRORS as error:
            result["model"] = {"status":"blocked", "category":type(error).__name__, "message":str(error)}
            result["blockers"].append("bge-model")
        result["model_downloaded_bytes"] = model_acquisition.downloader.budget.downloaded
    result.update({"downloaded_bytes":budget.downloaded, "finished_at":utcnow(), "status":"partial" if result["blockers"] else "ok"})
    if (root / "data/databases/intelligence.sqlite").exists():
        with connect(root / "data/databases/intelligence.sqlite",True) as db:
            result["active_store_counts"] = {"cve_identities":db.execute("SELECT count(*) FROM cve").fetchone()[0], "documents":db.execute("SELECT count(*) FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1").fetchone()[0], "snapshots":db.execute("SELECT count(*) FROM snapshots WHERE active=1").fetchone()[0]}
    atomic_json(root / "reports/M5-acquisition.json", result)
    return result
