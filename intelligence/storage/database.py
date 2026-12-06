"""Transactional SQLite storage with explicit schema migrations, provenance, and read-only enforcement."""
from __future__ import annotations

import json
import re
import sqlite3
from collections import OrderedDict
from contextlib import contextmanager
import copy
from pathlib import Path
import threading
from typing import Any, Callable, Iterable, Iterator

from ..common import digest, utcnow
from ..ingest.registry import Source
from ..normalize.applicability import evaluate_affected_entry

CURRENT_SCHEMA_VERSION = 3

SCHEMA_V1 = """
CREATE TABLE sources(id TEXT PRIMARY KEY, canonical_url TEXT NOT NULL, license_url TEXT NOT NULL, license_status TEXT NOT NULL);
CREATE TABLE snapshots(id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES sources(id), revision TEXT NOT NULL, fetched_at TEXT NOT NULL, sha256 TEXT NOT NULL, path TEXT NOT NULL, status TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL);
CREATE INDEX snapshots_source ON snapshots(source_id,active);
CREATE TABLE documents(id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshots(id), source_url TEXT NOT NULL, title TEXT NOT NULL, section TEXT NOT NULL, language TEXT NOT NULL, text_hash TEXT NOT NULL, license TEXT NOT NULL, body TEXT NOT NULL, type TEXT NOT NULL, external_id TEXT, UNIQUE(snapshot_id,source_url,section,text_hash));
CREATE TABLE chunks(id TEXT PRIMARY KEY, document_id TEXT NOT NULL REFERENCES documents(id), ordinal INTEGER NOT NULL, text TEXT NOT NULL, token_count INTEGER NOT NULL, text_hash TEXT NOT NULL, UNIQUE(document_id,ordinal));
CREATE INDEX chunks_document ON chunks(document_id);
CREATE TABLE cve(id TEXT PRIMARY KEY, status TEXT NOT NULL, published_at TEXT, modified_at TEXT);
CREATE TABLE cve_assertions(id TEXT PRIMARY KEY, cve_id TEXT NOT NULL REFERENCES cve(id), snapshot_id TEXT NOT NULL REFERENCES snapshots(id), source_record_id TEXT NOT NULL, description TEXT, raw_record_hash TEXT NOT NULL, status TEXT NOT NULL, published_at TEXT, modified_at TEXT, UNIQUE(cve_id,snapshot_id,source_record_id,raw_record_hash));
CREATE INDEX assertions_cve ON cve_assertions(cve_id,snapshot_id);
CREATE TABLE metrics(assertion_id TEXT NOT NULL REFERENCES cve_assertions(id), scheme TEXT NOT NULL, score REAL, vector TEXT, source TEXT);
CREATE TABLE weaknesses(assertion_id TEXT NOT NULL REFERENCES cve_assertions(id), cwe_id TEXT NOT NULL);
CREATE TABLE affected(assertion_id TEXT NOT NULL REFERENCES cve_assertions(id), ecosystem TEXT, vendor TEXT, product TEXT, version_expression TEXT, version_scheme TEXT, raw_json TEXT NOT NULL);
CREATE TABLE "references"(assertion_id TEXT NOT NULL REFERENCES cve_assertions(id), url TEXT NOT NULL);
CREATE TABLE kev(cve_id TEXT NOT NULL REFERENCES cve(id), snapshot_id TEXT NOT NULL REFERENCES snapshots(id), date_added TEXT, action TEXT, PRIMARY KEY(cve_id,snapshot_id));
CREATE TABLE aliases(source_id TEXT NOT NULL REFERENCES sources(id), external_id TEXT NOT NULL, cve_id TEXT NOT NULL REFERENCES cve(id), PRIMARY KEY(source_id,external_id,cve_id));
CREATE TABLE sync_state(source_id TEXT PRIMARY KEY REFERENCES sources(id), cursor TEXT, last_success TEXT, status TEXT NOT NULL);
CREATE TABLE exclusions(snapshot_id TEXT NOT NULL REFERENCES snapshots(id), record_id TEXT NOT NULL, reason TEXT NOT NULL);
CREATE VIRTUAL TABLE chunk_fts USING fts5(chunk_id UNINDEXED, title, text, tokenize='unicode61');
PRAGMA user_version=1;
"""

SCHEMA_V2_TABLES = """
CREATE TABLE IF NOT EXISTS epss_scores(
    cve_id TEXT NOT NULL REFERENCES cve(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    epss_score REAL NOT NULL,
    percentile REAL NOT NULL,
    score_date TEXT NOT NULL,
    model_version TEXT,
    PRIMARY KEY(cve_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS epss_cve ON epss_scores(cve_id, score_date);

CREATE TABLE IF NOT EXISTS cpe_dictionary(
    cpe_name_id TEXT PRIMARY KEY,
    cpe23_uri TEXT NOT NULL,
    title TEXT,
    deprecated INTEGER NOT NULL DEFAULT 0,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    UNIQUE(cpe23_uri, snapshot_id)
);
CREATE INDEX IF NOT EXISTS cpe_uri ON cpe_dictionary(cpe23_uri);

CREATE TABLE IF NOT EXISTS cpe_matches(
    match_criteria_id TEXT NOT NULL,
    criteria TEXT NOT NULL,
    version_start_including TEXT,
    version_start_excluding TEXT,
    version_end_including TEXT,
    version_end_excluding TEXT,
    status TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    PRIMARY KEY(match_criteria_id, criteria, snapshot_id)
);
CREATE INDEX IF NOT EXISTS cpe_match_criteria ON cpe_matches(criteria);

CREATE TABLE IF NOT EXISTS advisories(
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    advisory_id TEXT NOT NULL,
    ecosystem TEXT,
    package_name TEXT,
    cve_id TEXT,
    summary TEXT,
    affected_ranges_json TEXT NOT NULL,
    fixed_versions_json TEXT NOT NULL,
    references_json TEXT NOT NULL,
    license TEXT,
    published_at TEXT,
    modified_at TEXT,
    withdrawn_at TEXT,
    UNIQUE(source_id, snapshot_id, advisory_id, ecosystem, package_name)
);
CREATE INDEX IF NOT EXISTS advisories_pkg ON advisories(ecosystem, package_name);
CREATE INDEX IF NOT EXISTS advisories_cve ON advisories(cve_id);

CREATE TABLE IF NOT EXISTS graph_nodes(
    node_id TEXT PRIMARY KEY,
    node_type TEXT NOT NULL,
    label TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS graph_nodes_type ON graph_nodes(node_type, label);

CREATE TABLE IF NOT EXISTS graph_edges(
    edge_id TEXT PRIMARY KEY,
    src_id TEXT NOT NULL REFERENCES graph_nodes(node_id),
    relationship_type TEXT NOT NULL,
    dst_id TEXT NOT NULL REFERENCES graph_nodes(node_id),
    source_id TEXT NOT NULL REFERENCES sources(id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
    evidence_reference TEXT NOT NULL,
    confidence REAL NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(src_id, relationship_type, dst_id, source_id, snapshot_id, evidence_reference)
);
CREATE INDEX IF NOT EXISTS graph_edges_src ON graph_edges(src_id, relationship_type);
CREATE INDEX IF NOT EXISTS graph_edges_dst ON graph_edges(dst_id, relationship_type);
"""


def _migrate_v1_to_v2(db: sqlite3.Connection) -> None:
    """Non-destructively migrate a v1 SQLite store to schema v2."""
    existing_cols = {r[1] for r in db.execute("PRAGMA table_info(documents)")}
    add_columns = [
        ("trust_tier", "TEXT NOT NULL DEFAULT 'tier_1_authoritative'"),
        ("document_version", "TEXT"),
        ("section_path", "TEXT"),
        ("vulnerability_category", "TEXT"),
        ("retrieved_at", "TEXT"),
    ]
    alters = "\n".join(
        f"ALTER TABLE documents ADD COLUMN {name} {defn};"
        for name, defn in add_columns
        if name not in existing_cols
    )
    script = f"BEGIN IMMEDIATE;\n{alters}\n{SCHEMA_V2_TABLES}\nPRAGMA user_version=2;\nCOMMIT;"
    db.executescript(script)


def _migrate_v2_to_v3(db: sqlite3.Connection) -> None:
    """Retain CPE identity across snapshots and explicit document relationship provenance."""
    db.executescript("""BEGIN IMMEDIATE;
    CREATE TABLE cpe_dictionary_v3(
      cpe_name_id TEXT NOT NULL,cpe23_uri TEXT NOT NULL,title TEXT,deprecated INTEGER NOT NULL DEFAULT 0,
      snapshot_id TEXT NOT NULL REFERENCES snapshots(id),PRIMARY KEY(cpe_name_id,snapshot_id),UNIQUE(cpe23_uri,snapshot_id));
    INSERT INTO cpe_dictionary_v3 SELECT * FROM cpe_dictionary;
    DROP TABLE cpe_dictionary;
    ALTER TABLE cpe_dictionary_v3 RENAME TO cpe_dictionary;
    CREATE INDEX cpe_uri ON cpe_dictionary(cpe23_uri);
    ALTER TABLE documents ADD COLUMN relations_json TEXT NOT NULL DEFAULT '{}';
    CREATE INDEX IF NOT EXISTS metrics_assertion ON metrics(assertion_id);
    CREATE INDEX IF NOT EXISTS affected_assertion ON affected(assertion_id);
    CREATE INDEX IF NOT EXISTS weaknesses_assertion ON weaknesses(assertion_id);
    CREATE INDEX IF NOT EXISTS references_assertion ON "references"(assertion_id);
    PRAGMA user_version=3;
    COMMIT;""")


@contextmanager
def connect(path: Path, readonly: bool = False) -> Iterator[sqlite3.Connection]:
    if not readonly:
        path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path.resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rwc"), uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    if readonly:
        db.execute("PRAGMA query_only=ON")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (1, 2, CURRENT_SCHEMA_VERSION):
            db.close()
            raise ValueError("Unsupported database schema")
    else:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA_V1 + "\nCOMMIT;")
            _migrate_v1_to_v2(db)
            _migrate_v2_to_v3(db)
        elif version == 1:
            _migrate_v1_to_v2(db)
            _migrate_v2_to_v3(db)
        elif version == 2:
            _migrate_v2_to_v3(db)
        elif version != CURRENT_SCHEMA_VERSION:
            db.close()
            raise ValueError("Unsupported database schema")
    try:
        with db:
            yield db
    finally:
        db.close()


def _ensure_source_row(db: sqlite3.Connection, source: Source) -> None:
    db.execute(
        "INSERT INTO sources VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
        "canonical_url=excluded.canonical_url,license_url=excluded.license_url,license_status=excluded.license_status",
        (source.source_id, source.canonical_url, source.license_url, source.license_review),
    )


def import_snapshot(
    path: Path,
    source: Source,
    manifest: dict[str, Any],
    records: Iterable[dict[str, Any]] = (),
    documents: Iterable[dict[str, Any]] = (),
    kev: Iterable[dict[str, Any]] = (),
    *,
    epss: Iterable[dict[str, Any]] = (),
    advisories: Iterable[dict[str, Any]] = (),
    cpe_items: Iterable[dict[str, Any]] = (),
    cpe_matches_rows: Iterable[dict[str, Any]] = (),
    resource_check: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """A single atomic source view. Prior view remains active on any parse/IO failure."""
    if not source.enabled or source.license_review != "reviewed" or not source.license:
        raise PermissionError("Cannot import a source with unreviewed license")
    snapshot_id = digest(source.source_id + manifest["revision"] + manifest["sha256"])
    with connect(path) as db:
        if db.execute("SELECT 1 FROM snapshots WHERE id=? AND status='ready'", (snapshot_id,)).fetchone():
            return {"snapshot_id": snapshot_id, "idempotent": True}
        def reserve(value: Any, rows: int=1) -> None:
            if resource_check is not None:
                size=len(json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf-8'))
                # Include repeated child assertion IDs, B-tree splits/old-page
                # journals, not only input bytes. The callback is throttled by
                # conservative write credits; no data is committed past quota.
                resource_check(size*8+max(1,rows)*131072+16384)
        alias_count=db.execute('SELECT count(*) FROM aliases WHERE source_id=?',(source.source_id,)).fetchone()[0]
        reserve(manifest,rows=alias_count+2)
        _ensure_source_row(db, source)
        db.execute("DELETE FROM aliases WHERE source_id=?", (source.source_id,))
        db.execute(
            "INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,0,?)",
            (
                snapshot_id,
                source.source_id,
                manifest["revision"],
                manifest["fetched_at"],
                manifest["sha256"],
                manifest["path"],
                "staging",
                manifest.get("kind", "official"),
            ),
        )

        count = 0
        for record in records:
            reserve(record,rows=2+sum(len(record.get(k,[])) for k in ('metrics','weaknesses','references','affected','aliases')))
            cve_id = record["id"].upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                raise ValueError("Invalid CVE identity")
            db.execute(
                "INSERT OR IGNORE INTO cve VALUES(?,?,?,?)",
                (cve_id, record["status"], record.get("published_at"), record.get("modified_at")),
            )
            assertion_id = digest(snapshot_id + cve_id + record["source_record_id"] + record["raw_record_hash"])
            if record.get("replace_cve_record"):
                # A delta is a complete CVE record, not an append of containers.
                # Remove vanished providers as well as changed assertions. Parent
                # metadata may change while container hashes remain identical.
                old_ids=[r[0] for r in db.execute("SELECT id FROM cve_assertions WHERE cve_id=? AND snapshot_id=?",(cve_id,snapshot_id))]
                for old_id in old_ids:
                    for del_sql in (
                        "DELETE FROM metrics WHERE assertion_id=?",
                        "DELETE FROM weaknesses WHERE assertion_id=?",
                        "DELETE FROM affected WHERE assertion_id=?",
                        'DELETE FROM "references" WHERE assertion_id=?',
                    ):
                        db.execute(del_sql, (old_id,))
                db.execute("DELETE FROM cve_assertions WHERE cve_id=? AND snapshot_id=?",(cve_id,snapshot_id))
            prior = db.execute(
                "SELECT id FROM cve_assertions WHERE cve_id=? AND snapshot_id=? AND source_record_id=?",
                (cve_id, snapshot_id, record["source_record_id"]),
            ).fetchone()
            if prior:
                if prior[0] == assertion_id:
                    continue
                for del_sql in (
                    "DELETE FROM metrics WHERE assertion_id=?",
                    "DELETE FROM weaknesses WHERE assertion_id=?",
                    "DELETE FROM affected WHERE assertion_id=?",
                    'DELETE FROM "references" WHERE assertion_id=?',
                ):
                    db.execute(del_sql, (prior[0],))
                db.execute("DELETE FROM cve_assertions WHERE id=?", (prior[0],))
            db.execute(
                "INSERT OR IGNORE INTO cve_assertions VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    assertion_id,
                    cve_id,
                    snapshot_id,
                    record["source_record_id"],
                    record.get("description"),
                    record["raw_record_hash"],
                    record["status"],
                    record.get("published_at"),
                    record.get("modified_at"),
                ),
            )
            metrics = record.get("metrics", [])
            if metrics:
                db.executemany(
                    "INSERT INTO metrics VALUES(?,?,?,?,?)",
                    ((assertion_id, m["scheme"], m.get("score"), m.get("vector"), m.get("source")) for m in metrics),
                )
            weaknesses = record.get("weaknesses", [])
            if weaknesses:
                db.executemany(
                    "INSERT INTO weaknesses VALUES(?,?)",
                    ((assertion_id, w) for w in weaknesses),
                )
            refs = record.get("references", [])
            if refs:
                db.executemany('INSERT INTO "references" VALUES(?,?)', ((assertion_id, r) for r in refs))
            affs = record.get("affected", [])
            if affs:
                db.executemany(
                    "INSERT INTO affected VALUES(?,?,?,?,?,?,?)",
                    (
                        (
                            assertion_id,
                            a.get("ecosystem"),
                            a.get("vendor"),
                            a.get("product"),
                            a.get("version_expression"),
                            a.get("version_scheme"),
                            json.dumps(a.get("raw", a), sort_keys=True),
                        )
                        for a in affs
                    ),
                )
            aliases = record.get("aliases", [])
            if aliases:
                db.executemany(
                    "INSERT OR IGNORE INTO aliases VALUES(?,?,?)",
                    ((source.source_id, alias, cve_id) for alias in aliases),
                )
            count += 1

        doc_count = 0
        default_tier = getattr(source, "trust_tier", "tier_1_authoritative")
        for doc in documents:
            reserve(doc)
            license_name = doc.get("license") or source.license
            if license_name not in {source.license, *getattr(source, "document_licenses", ())}:
                raise PermissionError("Document license is not approved for this source")
            text_hash = digest(doc["text"])
            doc_id = digest(snapshot_id + doc["source_url"] + doc["section"] + text_hash)
            db.execute(
                "INSERT OR IGNORE INTO documents("
                "id,snapshot_id,source_url,title,section,language,text_hash,license,body,type,external_id,"
                "trust_tier,document_version,section_path,vulnerability_category,retrieved_at,relations_json"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    doc_id,
                    snapshot_id,
                    doc["source_url"],
                    doc["title"],
                    doc["section"],
                    doc.get("language", "en"),
                    text_hash,
                    license_name,
                    doc["text"],
                    doc.get("type", "guidance"),
                    doc.get("external_id"),
                    doc.get("trust_tier", default_tier),
                    doc.get("document_version", manifest["revision"]),
                    doc.get("section_path", doc["section"]),
                    doc.get("vulnerability_category"),
                    doc.get("retrieved_at", manifest["fetched_at"]),
                    json.dumps({key: doc[key] for key in ("related_cwes", "related_capecs", "related_cves", "relationships", "provenance", "lifecycle_status") if key in doc},sort_keys=True,ensure_ascii=False),
                ),
            )
            doc_count += 1

        kev_count = 0
        for item in kev:
            reserve(item,rows=2)
            db.execute("INSERT OR IGNORE INTO cve VALUES(?,'UNKNOWN',NULL,NULL)", (item["cveID"],))
            db.execute(
                "INSERT OR IGNORE INTO kev VALUES(?,?,?,?)",
                (item["cveID"], snapshot_id, item.get("dateAdded"), item.get("requiredAction")),
            )
            kev_count += 1

        epss_count = 0
        epss_batch: list[tuple[Any, ...]] = []
        for row in epss:
            reserve(row,rows=2)
            cid = row["cve_id"].upper()
            db.execute("INSERT OR IGNORE INTO cve VALUES(?,'UNKNOWN',NULL,NULL)", (cid,))
            epss_batch.append(
                (cid, snapshot_id, float(row["epss_score"]), float(row["percentile"]), row["score_date"], row.get("model_version"))
            )
            epss_count += 1
            if len(epss_batch) >= 1000:
                db.executemany("INSERT OR IGNORE INTO epss_scores VALUES(?,?,?,?,?,?)",epss_batch)
                epss_batch.clear()
        if epss_batch:
            db.executemany("INSERT OR IGNORE INTO epss_scores VALUES(?,?,?,?,?,?)", epss_batch)

        adv_count = 0
        for adv in advisories:
            cve_id = adv.get("cve_id")
            cve_aliases={a.upper() for a in adv.get("aliases",[]) if re.fullmatch(r"CVE-\d{4}-\d{4,}",a.upper())}
            if cve_id: cve_aliases.add(cve_id.upper())
            reserve(adv,rows=1+len(cve_aliases)*(1+len(set(adv.get('aliases',[]))|set(adv.get('source_aliases',[]))|{adv['advisory_id']})))
            for cid in sorted(cve_aliases):
                db.execute("INSERT OR IGNORE INTO cve VALUES(?,'UNKNOWN',NULL,NULL)",(cid,))
                for alias in set(adv.get("aliases",[])) | set(adv.get('source_aliases',[])) | {adv["advisory_id"]}:
                    db.execute("INSERT OR IGNORE INTO aliases VALUES(?,?,?)",(source.source_id,alias,cid))
            adv_row_id = digest(
                f"{source.source_id}:{snapshot_id}:{adv['advisory_id']}:{adv.get('ecosystem','')}:{adv.get('package_name','')}"
            )
            db.execute(
                "INSERT OR IGNORE INTO advisories VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    adv_row_id,
                    source.source_id,
                    snapshot_id,
                    adv["advisory_id"],
                    adv.get("ecosystem"),
                    adv.get("package_name"),
                    cve_id,
                    adv.get("summary"),
                    json.dumps(adv.get("affected_ranges", []), sort_keys=True),
                    json.dumps(adv.get("fixed_versions", []), sort_keys=True),
                    json.dumps(adv.get("references", []), sort_keys=True),
                    adv.get("license"),
                    adv.get("published_at"),
                    adv.get("modified_at"),
                    adv.get("withdrawn_at"),
                ),
            )
            adv_count += 1

        cpe_count = 0
        cpe_batch: list[tuple[Any, ...]] = []
        for item in cpe_items:
            reserve(item)
            cpe_batch.append(
                (item["cpe_name_id"], item["cpe23_uri"], item.get("title"), int(bool(item.get("deprecated"))), snapshot_id)
            )
            cpe_count += 1
            if len(cpe_batch) >= 2000:
                db.executemany("INSERT OR IGNORE INTO cpe_dictionary VALUES(?,?,?,?,?)", cpe_batch)
                cpe_batch.clear()
        if cpe_batch:
            db.executemany("INSERT OR IGNORE INTO cpe_dictionary VALUES(?,?,?,?,?)", cpe_batch)

        cpe_match_count = 0
        match_batch: list[tuple[Any, ...]] = []
        for m in cpe_matches_rows:
            reserve(m)
            match_batch.append(
                (
                    m["match_criteria_id"],
                    m["criteria"],
                    m.get("version_start_including"),
                    m.get("version_start_excluding"),
                    m.get("version_end_including"),
                    m.get("version_end_excluding"),
                    m.get("status", "Active"),
                    snapshot_id,
                )
            )
            cpe_match_count += 1
            if len(match_batch) >= 2000:
                db.executemany("INSERT OR IGNORE INTO cpe_matches VALUES(?,?,?,?,?,?,?,?)", match_batch)
                match_batch.clear()
        if match_batch:
            db.executemany("INSERT OR IGNORE INTO cpe_matches VALUES(?,?,?,?,?,?,?,?)", match_batch)

        db.execute("UPDATE snapshots SET active=0 WHERE source_id=?", (source.source_id,))
        db.execute("UPDATE snapshots SET status='ready',active=1 WHERE id=?", (snapshot_id,))
        # CVE Program identity/status is preferred; otherwise retain the source's explicit status.
        for row in db.execute("SELECT DISTINCT cve_id FROM cve_assertions WHERE snapshot_id=?", (snapshot_id,)).fetchall():
            reserve(tuple(row))
            latest = db.execute(
                "SELECT a.* FROM cve_assertions a JOIN snapshots s ON s.id=a.snapshot_id "
                "WHERE a.cve_id=? AND s.active=1 "
                "ORDER BY (s.source_id='cve') DESC, (a.status='REJECTED') DESC, s.fetched_at DESC LIMIT 1",
                (row[0],),
            ).fetchone()
            db.execute(
                "UPDATE cve SET status=?,published_at=?,modified_at=? WHERE id=?",
                (latest["status"], latest["published_at"], latest["modified_at"], row[0]),
            )
        db.execute("INSERT OR REPLACE INTO sync_state VALUES(?,?,?,?)", (source.source_id, manifest["revision"], utcnow(), "ready"))
        if db.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Foreign key validation failed")
        if resource_check is not None:
            resource_check(0)  # Must run BEFORE the connection context commits.
    return {
        "snapshot_id": snapshot_id,
        "records": count,
        "documents": doc_count,
        "kev_records": kev_count,
        "epss_records": epss_count,
        "advisories": adv_count,
        "cpe_items": cpe_count,
        "cpe_matches": cpe_match_count,
        "idempotent": False,
    }


def cve_lookup(db: sqlite3.Connection, cve_id: str) -> dict[str, Any] | None:
    cve_id = cve_id.upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Exact CVE identifier required")
    identity = db.execute("SELECT * FROM cve WHERE id=?", (cve_id,)).fetchone()
    if identity is None:
        return None
    assertions = []
    for row in db.execute(
        "SELECT a.*,s.source_id,s.revision,s.kind,s.sha256 snapshot_hash,s.path snapshot_path "
        "FROM cve_assertions a JOIN snapshots s ON s.id=a.snapshot_id "
        "WHERE cve_id=? AND s.active=1 AND s.status='ready' ORDER BY s.source_id,a.source_record_id",
        (cve_id,),
    ):
        item = dict(row)
        item["metrics"] = [
            dict(m) for m in db.execute("SELECT scheme,score,vector,source FROM metrics WHERE assertion_id=?", (row["id"],))
        ]
        item["weaknesses"] = [
            r[0] for r in db.execute("SELECT cwe_id FROM weaknesses WHERE assertion_id=?", (row["id"],))
        ]
        item["references"] = [
            r[0] for r in db.execute('SELECT url FROM "references" WHERE assertion_id=?', (row["id"],))
        ]
        item["affected"] = [
            dict(a)
            for a in db.execute(
                "SELECT ecosystem,vendor,product,version_expression,version_scheme,raw_json FROM affected WHERE assertion_id=?",
                (row["id"],),
            )
        ]
        assertions.append(item)
    kev = [
        dict(r)
        for r in db.execute(
            "SELECT k.*,s.revision FROM kev k JOIN snapshots s ON s.id=k.snapshot_id WHERE cve_id=? AND s.active=1",
            (cve_id,),
        )
    ]

    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    epss_rows: list[dict[str, Any]] = []
    if "epss_scores" in tables:
        epss_rows = [
            dict(r)
            for r in db.execute(
                "SELECT e.cve_id,e.epss_score,e.percentile,e.score_date,e.model_version,e.snapshot_id,s.revision "
                "FROM epss_scores e JOIN snapshots s ON s.id=e.snapshot_id "
                "WHERE e.cve_id=? AND s.active=1 ORDER BY e.score_date DESC",
                (cve_id,),
            )
        ]
    adv_rows: list[dict[str, Any]] = []
    if "advisories" in tables:
        adv_rows = [
            dict(r)
            for r in db.execute(
                "SELECT adv.advisory_id,adv.source_id,adv.ecosystem,adv.package_name,adv.cve_id,adv.summary,"
                "adv.affected_ranges_json,adv.fixed_versions_json,adv.license,adv.published_at,adv.modified_at,adv.withdrawn_at,adv.snapshot_id,s.revision "
                "FROM advisories adv JOIN snapshots s ON s.id=adv.snapshot_id "
                "WHERE s.active=1 AND (adv.cve_id=? OR EXISTS (SELECT 1 FROM aliases al WHERE al.source_id=adv.source_id AND al.external_id=adv.advisory_id AND al.cve_id=?)) ORDER BY adv.advisory_id,adv.ecosystem,adv.package_name",
                (cve_id, cve_id),
            )
        ]

    if not assertions and not kev and not epss_rows and not adv_rows:
        return None

    limitations = ["Retrieval is not verification; version applicability is unknown."]
    if any(a["kind"] == "synthetic-fixture" for a in assertions):
        limitations.append("Synthetic fixture assertions; statuses, scores and descriptions are not factual CVE data.")
    if any(a["source_id"] == "nvd" for a in assertions):
        limitations.append("This product uses the NVD API but is not endorsed or certified by the NVD.")
        limitations.append("Normalized projections are local analyses; original NVD content remains unmodified in its raw snapshot.")
    if epss_rows:
        limitations.append("EPSS reflects statistical probability estimates, not proof of active exploitation or target exposure.")
    if any(r.get("withdrawn_at") for r in adv_rows):
        limitations.append("One or more linked advisories are withdrawn and do not assert active vulnerability status.")

    out: dict[str, Any] = {
        **dict(identity),
        "assertions": assertions,
        "kev": {"status": "listed" if kev else "unknown", "records": kev},
        "exposure": "unknown",
        "limitations": limitations,
    }
    if epss_rows:
        out["epss"] = {"status": "available", "records": epss_rows}
    if adv_rows:
        out["advisories"] = adv_rows
    return out


def advisory_lookup(db: sqlite3.Connection, identifier: str) -> dict[str, Any] | None:
    """Resolve GHSA/PYSEC advisory IDs and aliases against active snapshots into structured vulnerability evidence."""
    ident_upper = identifier.strip().upper()
    if not re.fullmatch(r"(?:GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}|PYSEC-\d{4}-\d+)", ident_upper):
        raise ValueError("Valid GHSA or PYSEC advisory identifier required")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    adv_rows: list[dict[str, Any]] = []
    if "advisories" in tables:
        adv_rows = [
            dict(r)
            for r in db.execute(
                "SELECT adv.advisory_id,adv.source_id,adv.ecosystem,adv.package_name,adv.cve_id,adv.summary,"
                "adv.affected_ranges_json,adv.fixed_versions_json,adv.license,adv.published_at,adv.modified_at,"
                "adv.withdrawn_at,adv.snapshot_id,s.revision "
                "FROM advisories adv JOIN snapshots s ON s.id=adv.snapshot_id "
                "WHERE s.active=1 AND s.status='ready' AND upper(adv.advisory_id)=? "
                "ORDER BY adv.advisory_id,adv.ecosystem,adv.package_name",
                (ident_upper,),
            )
        ]
    alias_cves: list[str] = [
        r[0]
        for r in db.execute(
            "SELECT DISTINCT upper(al.cve_id) FROM aliases al "
            "WHERE upper(al.external_id)=? "
            "AND EXISTS (SELECT 1 FROM snapshots s WHERE s.source_id=al.source_id AND s.active=1 AND s.status='ready') "
            "ORDER BY upper(al.cve_id)",
            (ident_upper,),
        )
    ]
    for row in adv_rows:
        if row.get("cve_id") and row["cve_id"].upper() not in alias_cves:
            alias_cves.append(row["cve_id"].upper())
    alias_cves = sorted(dict.fromkeys(alias_cves))
    if not adv_rows and not alias_cves:
        return None

    linked_assertions: list[dict[str, Any]] = []
    kev_records: list[dict[str, Any]] = []
    epss_records: list[dict[str, Any]] = []
    limitations = ["Retrieval is not verification; version applicability is unknown."]
    if any(r.get("withdrawn_at") for r in adv_rows):
        limitations.append("One or more linked advisories are withdrawn and do not assert active vulnerability status.")
    for cid in alias_cves[:10]:
        rec = cve_lookup(db, cid)
        if rec is None:
            continue
        linked_assertions.extend(rec.get("assertions", []))
        kev_records.extend(rec.get("kev", {}).get("records", []))
        epss_records.extend(rec.get("epss", {}).get("records", []))
        for lim in rec.get("limitations", []):
            if lim not in limitations:
                limitations.append(lim)

    all_withdrawn = bool(adv_rows) and all(r.get("withdrawn_at") for r in adv_rows)
    out: dict[str, Any] = {
        "id": ident_upper,
        "status": "WITHDRAWN" if all_withdrawn else "PUBLISHED",
        "published_at": adv_rows[0]["published_at"] if adv_rows else None,
        "modified_at": adv_rows[0]["modified_at"] if adv_rows else None,
        "aliases": alias_cves,
        "assertions": linked_assertions,
        "kev": {"status": "listed" if kev_records else "unknown", "records": kev_records},
        "advisories": adv_rows,
        "exposure": "unknown",
        "limitations": limitations,
    }
    if epss_records:
        out["epss"] = {"status": "available", "records": epss_records}
    return out


def version_applicability(evidence: dict[str, Any], version: str | None) -> str:
    """Evaluate structured version evidence without naive lexical string ordering."""
    return evaluate_affected_entry(evidence, version)


_COVERAGE_CACHE_LOCK = threading.Lock()
_COVERAGE_CACHE: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()

_COVERAGE_TABLE_QUERIES: dict[str, str] = {
    "cve_assertions": (
        "SELECT snapshot_id, count(*) FROM cve_assertions "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "kev": (
        "SELECT snapshot_id, count(*) FROM kev "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "epss_scores": (
        "SELECT snapshot_id, count(*) FROM epss_scores "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "advisories": (
        "SELECT snapshot_id, count(*) FROM advisories "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "documents": (
        "SELECT snapshot_id, count(*) FROM documents "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "cpe_dictionary": (
        "SELECT snapshot_id, count(*) FROM cpe_dictionary "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
    "cpe_matches": (
        "SELECT snapshot_id, count(*) FROM cpe_matches "
        "WHERE snapshot_id IN (SELECT id FROM snapshots WHERE active=1 AND status='ready') GROUP BY snapshot_id"
    ),
}

_ROWID_PROBE_TABLES = (
    ("cve", "SELECT coalesce(max(rowid), 0) FROM cve"),
    ("cve_assertions", "SELECT coalesce(max(rowid), 0) FROM cve_assertions"),
    ("kev", "SELECT coalesce(max(rowid), 0) FROM kev"),
    ("epss_scores", "SELECT coalesce(max(rowid), 0) FROM epss_scores"),
    ("advisories", "SELECT coalesce(max(rowid), 0) FROM advisories"),
    ("documents", "SELECT coalesce(max(rowid), 0) FROM documents"),
    ("chunks", "SELECT coalesce(max(rowid), 0) FROM chunks"),
    ("cpe_dictionary", "SELECT coalesce(max(rowid), 0) FROM cpe_dictionary"),
    ("cpe_matches", "SELECT coalesce(max(rowid), 0) FROM cpe_matches"),
    ("graph_nodes", "SELECT coalesce(max(rowid), 0) FROM graph_nodes"),
    ("graph_edges", "SELECT coalesce(max(rowid), 0) FROM graph_edges"),
)


def _coverage_cache_key(
    db: sqlite3.Connection,
    tables: set[str],
    active_snaps: dict[str, dict[str, Any]],
    schema_ver: int,
) -> tuple[Any, ...] | None:
    try:
        db_list = db.execute("PRAGMA database_list").fetchall()
        main_file = next((row[2] for row in db_list if row[1] == "main"), "")
    except sqlite3.Error:
        return None
    if not main_file:
        return None
    db_path = Path(main_file)
    try:
        st = db_path.stat()
        file_sig: tuple[Any, ...] = (str(db_path.resolve()), st.st_size, st.st_mtime_ns)
    except OSError:
        return None
    wal_path = Path(str(db_path) + "-wal")
    try:
        wst = wal_path.stat()
        wal_sig: tuple[int, int] | None = (wst.st_size, wst.st_mtime_ns)
    except OSError:
        wal_sig = None
    snaps_sig = tuple(
        sorted((sid, s["id"], s["revision"], s["status"], s["fetched_at"]) for sid, s in active_snaps.items())
    )
    rowids = tuple(db.execute(q).fetchone()[0] if t in tables else -1 for t, q in _ROWID_PROBE_TABLES)
    return (file_sig, wal_sig, schema_ver, snaps_sig, rowids, db.total_changes)


def source_coverage_summary(
    db: sqlite3.Connection,
    *,
    knowledge_db: sqlite3.Connection | None = None,
    graph_db: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Summarize active source provenance, record/document/chunk/graph counts, and disabled sources."""
    from ..ingest.registry import Registry
    from .descriptor import KNOWLEDGE_SOURCE_IDS

    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    active_snaps = {
        r["source_id"]: dict(r)
        for r in db.execute("SELECT * FROM snapshots WHERE active=1 AND status='ready'")
    }
    schema_ver = db.execute("PRAGMA user_version").fetchone()[0]
    kdb = knowledge_db if knowledge_db is not None else db
    gdb = graph_db if graph_db is not None else db
    know_tables = tables if kdb is db else {r[0] for r in kdb.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    know_active_snaps = (
        active_snaps
        if kdb is db
        else {r["source_id"]: dict(r) for r in kdb.execute("SELECT * FROM snapshots WHERE active=1 AND status='ready'")}
    )
    know_schema_ver = schema_ver if kdb is db else kdb.execute("PRAGMA user_version").fetchone()[0]
    graph_tables = tables if gdb is db else {r[0] for r in gdb.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    graph_schema_ver = schema_ver if gdb is db else gdb.execute("PRAGMA user_version").fetchone()[0]

    registry = Registry()
    reg_sig = tuple(
        sorted((sid, src.enabled, src.license_review, src.license, src.trust_tier) for sid, src in registry.sources.items())
    )
    struct_key = _coverage_cache_key(db, tables, active_snaps, schema_ver)
    know_key = struct_key if kdb is db else _coverage_cache_key(kdb, know_tables, know_active_snaps, know_schema_ver)
    graph_key = struct_key if gdb is db else _coverage_cache_key(gdb, graph_tables, active_snaps, graph_schema_ver)
    cache_key = (
        (struct_key, know_key, graph_key, reg_sig)
        if (struct_key is not None and know_key is not None and graph_key is not None)
        else None
    )
    if cache_key is not None:
        with _COVERAGE_CACHE_LOCK:
            cached = _COVERAGE_CACHE.get(cache_key)
            if cached is not None:
                _COVERAGE_CACHE.move_to_end(cache_key)
                return copy.deepcopy(cached)

    def snapshot_counts(conn: sqlite3.Connection, conn_tables: set[str], conn_snaps: dict[str, dict[str, Any]], table: str) -> dict[str, int]:
        if table not in conn_tables:
            return {}
        # CPE feeds normally contain one immutable snapshot. Count/min/max uses
        # the existing covering index in one pass, avoiding a multi-million-row
        # GROUP BY temporary B-tree. Mixed history uses the exact legacy query.
        if table in ("cpe_dictionary", "cpe_matches"):
            total, first, last = conn.execute(
                "SELECT count(*),min(snapshot_id),max(snapshot_id) FROM " + table
            ).fetchone()
            if not total:
                return {}
            if first == last:
                return {first: total} if first in {s["id"] for s in conn_snaps.values()} else {}
        query = _COVERAGE_TABLE_QUERIES[table]
        return {r[0]: r[1] for r in conn.execute(query)}

    counts = {
        name: (
            snapshot_counts(kdb, know_tables, know_active_snaps, name)
            if name == "documents"
            else snapshot_counts(db, tables, active_snaps, name)
        )
        for name in _COVERAGE_TABLE_QUERIES
    }
    chunk_counts = {
        r[0]: r[1]
        for r in kdb.execute(
            "SELECT d.snapshot_id,count(*) FROM chunks c JOIN documents d ON d.id=c.document_id "
            "JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready' GROUP BY d.snapshot_id"
        )
    }
    doc_sources = {
        r[0]
        for r in kdb.execute(
            "SELECT DISTINCT s.source_id FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
        )
    }
    merged_snaps = dict(active_snaps)
    for source_id, k_snap in know_active_snaps.items():
        if source_id in doc_sources or source_id in KNOWLEDGE_SOURCE_IDS or source_id not in active_snaps:
            merged_snaps[source_id] = k_snap

    sources_report: dict[str, Any] = {}
    for source_id, src in registry.sources.items():
        if source_id == "fixture":
            continue
        snap = merged_snaps.get(source_id)
        if snap is None:
            sources_report[source_id] = {
                "enabled": src.enabled,
                "license_review": src.license_review,
                "license": src.license,
                "trust_tier": src.trust_tier,
                "status": "disabled" if not src.enabled else "not_ingested",
                "revision": None,
                "fetched_at": None,
                "assertions": 0,
                "kev_records": 0,
                "epss_records": 0,
                "advisories": 0,
                "documents": 0,
                "chunks": 0,
                'cpe_entries':0,
                'cpe_match_records':0,
            }
            continue
        sid = snap["id"]
        s_sid = active_snaps[source_id]["id"] if source_id in active_snaps else sid
        k_sid = know_active_snaps[source_id]["id"] if source_id in know_active_snaps else sid
        assertions=counts['cve_assertions'].get(s_sid,0)
        kev_cnt=counts['kev'].get(s_sid,0)
        epss_cnt=counts['epss_scores'].get(s_sid,0)
        adv_cnt=counts['advisories'].get(s_sid,0)
        doc_cnt=counts['documents'].get(k_sid,0)
        chunk_cnt=chunk_counts.get(k_sid,0)
        sources_report[source_id] = {
            "enabled": src.enabled,
            "license_review": src.license_review,
            "license": src.license,
            "trust_tier": src.trust_tier,
            "status": snap["status"],
            "snapshot_id": sid,
            "revision": snap["revision"],
            "fetched_at": snap["fetched_at"],
            "assertions": assertions,
            "kev_records": kev_cnt,
            "epss_records": epss_cnt,
            "advisories": adv_cnt,
            "documents": doc_cnt,
            "chunks": chunk_cnt,
            'cpe_entries':counts['cpe_dictionary'].get(s_sid,0),
            'cpe_match_records':counts['cpe_matches'].get(s_sid,0),
        }

    graph_nodes = gdb.execute("SELECT count(*) FROM graph_nodes").fetchone()[0] if "graph_nodes" in graph_tables else 0
    graph_edges = gdb.execute("SELECT count(*) FROM graph_edges").fetchone()[0] if "graph_edges" in graph_tables else 0
    report = {
        "schema_version": schema_ver,
        "unique_cves": db.execute("SELECT count(*) FROM cve").fetchone()[0],
        "active_snapshots": len(merged_snaps),
        "active_documents": sum(v["documents"] for v in sources_report.values()),
        "indexed_chunks": sum(v["chunks"] for v in sources_report.values()),
        "active_cpe_entries": sum(counts["cpe_dictionary"].values()),
        "active_cpe_matches": sum(counts["cpe_matches"].values()),
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
        "sources": sources_report,
        "exposure": "unknown",
    }
    if cache_key is not None:
        with _COVERAGE_CACHE_LOCK:
            _COVERAGE_CACHE[cache_key] = copy.deepcopy(report)
            _COVERAGE_CACHE.move_to_end(cache_key)
            if len(_COVERAGE_CACHE) > 8:
                _COVERAGE_CACHE.popitem(last=False)
    return report
