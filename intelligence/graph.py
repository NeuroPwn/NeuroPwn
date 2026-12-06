"""Lightweight SQLite provenance-backed vulnerability evidence graph.

Builds nodes and directed provenance-carrying edges strictly from explicit
database records and documented cross-references (never from embedding
similarity). Provides bounded, cycle-safe read-only traversal.
"""
from __future__ import annotations
from .normalize.cpe import parse_cpe

import json
import re
import sqlite3
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .common import digest, utcnow

MAX_GRAPH_DEPTH = 3
MAX_GRAPH_LIMIT = 100

VALID_RELATIONSHIPS = frozenset(
    {
        "DOCUMENTED_IN",
        "REFERENCES",
        "HAS_WEAKNESS",
        "AFFECTS_PRODUCT",
        "REQUIRES_ENVIRONMENT",
        "EXPLOITED_IN_KEV",
        "RELATES_TO_CAPEC",
        "MAPS_TO_ATTACK",
        "TRACKED_BY_ADVISORY",
        "REMEDIATED_BY",
        "VERIFIED_BY_CONTROL",
    }
)

DOCUMENT_OVERLAY_RELATIONSHIPS = frozenset(
    {"DOCUMENTED_IN", "RELATES_TO_CAPEC", "MAPS_TO_ATTACK", "REFERENCES", "REMEDIATED_BY", "VERIFIED_BY_CONTROL"}
)

_DOCUMENT_GRAPH_DDL = """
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


def make_node_id(node_type: str, key: str) -> str:
    """Deterministic node identifier from type and normalized canonical key."""
    return digest(f"{node_type}:{key}")


def make_edge_id(
    src_id: str,
    relationship_type: str,
    dst_id: str,
    source_id: str,
    snapshot_id: str,
    evidence_reference: str,
) -> str:
    """Deterministic edge identifier preserving independent per-source provenance."""
    return digest(
        f"{src_id}|{relationship_type}|{dst_id}|{source_id}|{snapshot_id}|{evidence_reference}"
    )


def _upsert_node(
    nodes_map: dict[str, tuple[str, str, str, str]],
    node_type: str,
    canonical_key: str,
    label: str,
    metadata: dict[str, Any] | None = None,
) -> str:
    nid = make_node_id(node_type, canonical_key)
    if nid not in nodes_map:
        nodes_map[nid] = (
            nid,
            node_type,
            label,
            json.dumps(metadata or {}, sort_keys=True),
        )
    return nid


def _add_edge(
    edges_map: dict[str, tuple[str, str, str, str, str, str, str, float, str]],
    *,
    src_id: str,
    relationship_type: str,
    dst_id: str,
    source_id: str,
    snapshot_id: str,
    evidence_reference: str,
    confidence: float,
    created_at: str,
) -> None:
    if relationship_type not in VALID_RELATIONSHIPS:
        raise ValueError(f"Unsupported graph relationship: {relationship_type}")
    eid = make_edge_id(src_id, relationship_type, dst_id, source_id, snapshot_id, evidence_reference)
    if eid not in edges_map:
        edges_map[eid] = (
            eid,
            src_id,
            relationship_type,
            dst_id,
            source_id,
            snapshot_id,
            evidence_reference,
            float(confidence),
            created_at,
        )


def _product_key_and_label(row: sqlite3.Row) -> tuple[str, str, dict[str, Any]] | None:
    vendor = (row["vendor"] or "").strip()
    product = (row["product"] or "").strip()
    ecosystem = (row["ecosystem"] or "").strip()
    raw = {}
    if row["raw_json"]:
        try:
            raw = json.loads(row["raw_json"])
        except ValueError:
            raw = {}
    criteria = raw.get("criteria") or ""
    if not product and criteria:
        try:
            cpe=parse_cpe(criteria)
            vendor=vendor or cpe["vendor"].literal or ""
            product=cpe["product"].literal or ""
        except ValueError:
            pass
    if not product and not vendor:
        return None
    label = "/".join(p for p in (ecosystem, vendor, product) if p)
    key = label.lower()
    return key, label, {"ecosystem": ecosystem or None, "vendor": vendor or None, "product": product or None, "environment_predicate": raw.get("vulnerable") is False}


def build_evidence_graph(db: sqlite3.Connection, *, resource_check: Callable[[int], None] | None = None) -> dict[str, Any]:
    """Rebuild provenance-backed graph nodes and edges deterministically from active data."""
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "graph_nodes" not in tables or "graph_edges" not in tables:
        raise ValueError("Graph tables require schema v2 migration")

    now = utcnow()
    nodes_map: dict[str, tuple[str, str, str, str]] = {}
    edges_map: dict[str, tuple[str, str, str, str, str, str, str, float, str]] = {}

    # 1. CVE assertion nodes + weaknesses (CVE->CWE) + product edges (CVE->Product)
    assertions = db.execute(
        "SELECT ca.id,ca.cve_id,ca.snapshot_id,ca.source_record_id,ca.status,s.source_id "
        "FROM cve_assertions ca JOIN snapshots s ON s.id=ca.snapshot_id "
        "WHERE s.active=1 AND s.status='ready'"
    ).fetchall()
    cve_node_by_id: dict[str, str] = {}
    for a in assertions:
        cid = a["cve_id"].upper()
        cve_nid = _upsert_node(nodes_map, "cve", cid, cid, {"status": a["status"]})
        cve_node_by_id[cid] = cve_nid

        for w in db.execute("SELECT cwe_id FROM weaknesses WHERE assertion_id=?", (a["id"],)):
            cwe_id = w["cwe_id"].upper()
            if not re.fullmatch(r"CWE-\d+", cwe_id):
                continue
            cwe_nid = _upsert_node(nodes_map, "cwe", cwe_id, cwe_id, {})
            _add_edge(
                edges_map,
                src_id=cve_nid,
                relationship_type="HAS_WEAKNESS",
                dst_id=cwe_nid,
                source_id=a["source_id"],
                snapshot_id=a["snapshot_id"],
                evidence_reference=f"assertion:{a['id']}",
                confidence=1.0,
                created_at=now,
            )

        for aff in db.execute(
            "SELECT ecosystem,vendor,product,raw_json FROM affected WHERE assertion_id=?", (a["id"],)
        ):
            prod_info = _product_key_and_label(aff)
            if prod_info:
                pkey, plabel, pmeta = prod_info
                prod_nid = _upsert_node(nodes_map, "product", pkey, plabel, pmeta)
                _add_edge(
                    edges_map,
                    src_id=cve_nid,
                    relationship_type="REQUIRES_ENVIRONMENT" if pmeta["environment_predicate"] else "AFFECTS_PRODUCT",
                    dst_id=prod_nid,
                    source_id=a["source_id"],
                    snapshot_id=a["snapshot_id"],
                    evidence_reference=f"assertion:{a['id']}:{pkey}",
                    confidence=1.0,
                    created_at=now,
                )

    # 2. CISA KEV membership edges (CVE -> KEV entry)
    for k in db.execute(
        "SELECT k.cve_id,k.snapshot_id,k.date_added,k.action,s.source_id "
        "FROM kev k JOIN snapshots s ON s.id=k.snapshot_id WHERE s.active=1 AND s.status='ready'"
    ):
        cid = k["cve_id"].upper()
        cve_nid = _upsert_node(nodes_map, "cve", cid, cid, {})
        kev_nid = _upsert_node(
            nodes_map,
            "kev",
            f"KEV:{cid}",
            f"CISA KEV {cid}",
            {"cve_id": cid, "date_added": k["date_added"], "action": k["action"]},
        )
        _add_edge(
            edges_map,
            src_id=cve_nid,
            relationship_type="EXPLOITED_IN_KEV",
            dst_id=kev_nid,
            source_id=k["source_id"],
            snapshot_id=k["snapshot_id"],
            evidence_reference=f"kev:{cid}",
            confidence=1.0,
            created_at=now,
        )

    # 3. Structured Advisory edges (Advisory -> CVE & Advisory -> Product)
    if "advisories" in tables:
        for adv in db.execute(
            "SELECT adv.*, s.revision FROM advisories adv JOIN snapshots s ON s.id=adv.snapshot_id "
            "WHERE s.active=1 AND s.status='ready'"
        ):
            adv_id = adv["advisory_id"]
            adv_nid = _upsert_node(
                nodes_map,
                "advisory",
                f"{adv['source_id']}:{adv_id}",
                adv_id,
                {"ecosystem": adv["ecosystem"], "package": adv["package_name"], "cve_id": adv["cve_id"]},
            )
            if adv["package_name"]:
                pkey = f"{(adv['ecosystem'] or 'unknown').lower()}/{adv['package_name'].lower()}"
                prod_nid = _upsert_node(
                    nodes_map,
                    "product",
                    pkey,
                    f"{adv['ecosystem']}/{adv['package_name']}",
                    {"ecosystem": adv["ecosystem"], "product": adv["package_name"]},
                )
                _add_edge(
                    edges_map,
                    src_id=adv_nid,
                    relationship_type="AFFECTS_PRODUCT",
                    dst_id=prod_nid,
                    source_id=adv["source_id"],
                    snapshot_id=adv["snapshot_id"],
                    evidence_reference=f"advisory:{adv_id}",
                    confidence=1.0,
                    created_at=now,
                )
            linked_cves={r[0] for r in db.execute("SELECT cve_id FROM aliases WHERE source_id=? AND external_id=?",(adv["source_id"],adv_id))}
            if adv["cve_id"]: linked_cves.add(adv["cve_id"].upper())
            for cid in sorted(linked_cves):
                cve_nid = _upsert_node(nodes_map, "cve", cid, cid, {})
                _add_edge(
                    edges_map,
                    src_id=adv_nid,
                    relationship_type="TRACKED_BY_ADVISORY",
                    dst_id=cve_nid,
                    source_id=adv["source_id"],
                    snapshot_id=adv["snapshot_id"],
                    evidence_reference=f"advisory:{adv_id}:{cid}",
                    confidence=1.0,
                    created_at=now,
                )

    # 4. Document-derived explicit relationships: CWE, CAPEC, ATT&CK, OWASP Controls & Guidance
    _collect_document_graph_rows(db, nodes_map, edges_map, now)
    _sync_graph_tables(db, nodes_map, edges_map, resource_check)
    return {"node_count": len(nodes_map), "edge_count": len(edges_map)}


_DOC_GRAPH_QUERY_BY_SCHEMA = {
    (True, True): (
        "SELECT d.id,d.snapshot_id,d.source_url,d.title,d.section,d.body,d.type,d.external_id,"
        "d.trust_tier trust_tier,d.relations_json relations_json,s.source_id "
        "FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
    ),
    (True, False): (
        "SELECT d.id,d.snapshot_id,d.source_url,d.title,d.section,d.body,d.type,d.external_id,"
        "d.trust_tier trust_tier,'{}' relations_json,s.source_id "
        "FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
    ),
    (False, True): (
        "SELECT d.id,d.snapshot_id,d.source_url,d.title,d.section,d.body,d.type,d.external_id,"
        "'tier_1_authoritative' trust_tier,d.relations_json relations_json,s.source_id "
        "FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
    ),
    (False, False): (
        "SELECT d.id,d.snapshot_id,d.source_url,d.title,d.section,d.body,d.type,d.external_id,"
        "'tier_1_authoritative' trust_tier,'{}' relations_json,s.source_id "
        "FROM documents d JOIN snapshots s ON s.id=d.snapshot_id WHERE s.active=1 AND s.status='ready'"
    ),
}


def _collect_document_graph_rows(
    db: sqlite3.Connection,
    nodes_map: dict[str, tuple[str, str, str, str]],
    edges_map: dict[str, tuple[str, str, str, str, str, str, str, float, str]],
    now: str,
) -> None:
    """Populate document-derived graph nodes and provenance edges from active documents."""
    doc_cols = {r[1] for r in db.execute("PRAGMA table_info(documents)")}
    query_sql = _DOC_GRAPH_QUERY_BY_SCHEMA[("trust_tier" in doc_cols, "relations_json" in doc_cols)]
    docs = db.execute(query_sql).fetchall()

    for d in docs:
        ext = (d["external_id"] or "").upper()
        dtype = d["type"]
        tier = d["trust_tier"]
        relations = json.loads(d["relations_json"] or "{}")
        if relations.get("lifecycle_status") in {"revoked", "withdrawn", "superseded"}:
            continue
        base_conf = 0.9 if tier == "tier_1_authoritative" else (0.7 if tier == "tier_2_community" else 0.5)

        if ext.startswith("CWE-"):
            cwe_nid = _upsert_node(nodes_map, "cwe", ext, ext, {"title": d["title"]})
            if "Potential" in d["body"] or "Mitigat" in d["body"] or len(d["body"]) > 80:
                g_nid = _upsert_node(
                    nodes_map,
                    "guidance",
                    d["id"],
                    f"{d['title']} ({ext})",
                    {"source_url": d["source_url"], "source_id": d["source_id"], "trust_tier": tier},
                )
                _add_edge(
                    edges_map,
                    src_id=cwe_nid,
                    relationship_type="DOCUMENTED_IN",
                    dst_id=g_nid,
                    source_id=d["source_id"],
                    snapshot_id=d["snapshot_id"],
                    evidence_reference=d["source_url"],
                    confidence=base_conf,
                    created_at=now,
                )
        elif ext.startswith("CAPEC-"):
            capec_nid = _upsert_node(
                nodes_map,
                "capec",
                ext,
                f"{ext}: {d['title']}",
                {"source_url": d["source_url"], "trust_tier": tier},
            )
            for ref_cwe in sorted(set(relations.get("related_cwes", []))):
                cwe_nid = _upsert_node(nodes_map, "cwe", ref_cwe, ref_cwe, {})
                _add_edge(
                    edges_map,
                    src_id=cwe_nid,
                    relationship_type="RELATES_TO_CAPEC",
                    dst_id=capec_nid,
                    source_id=d["source_id"],
                    snapshot_id=d["snapshot_id"],
                    evidence_reference=d["source_url"],
                    confidence=base_conf,
                    created_at=now,
                )
        elif re.fullmatch(r"(?:T|M|TA)\d+(?:\.\d+)?", ext):
            att_nid = _upsert_node(
                nodes_map,
                "attack",
                ext,
                f"{ext}: {d['title']}",
                {"source_url": d["source_url"], "type": dtype, "trust_tier": tier},
            )
            for ref_capec in sorted(set(relations.get("related_capecs", []))):
                capec_nid = _upsert_node(nodes_map, "capec", ref_capec, ref_capec, {})
                _add_edge(
                    edges_map,
                    src_id=capec_nid,
                    relationship_type="MAPS_TO_ATTACK",
                    dst_id=att_nid,
                    source_id=d["source_id"],
                    snapshot_id=d["snapshot_id"],
                    evidence_reference=d["source_url"],
                    confidence=base_conf,
                    created_at=now,
                )
        elif dtype == "standard":
            ctrl_nid = _upsert_node(
                nodes_map,
                "control",
                d["id"],
                f"{d['title']} :: {d['section']}",
                {"source_url": d["source_url"], "source_id": d["source_id"], "trust_tier": tier},
            )
            for ref_cwe in sorted(set(re.findall(r"\bCWE-\d+\b", d["body"].upper()))):
                cwe_nid = _upsert_node(nodes_map, "cwe", ref_cwe, ref_cwe, {})
                _add_edge(
                    edges_map,
                    src_id=cwe_nid,
                    relationship_type="REFERENCES",
                    dst_id=ctrl_nid,
                    source_id=d["source_id"],
                    snapshot_id=d["snapshot_id"],
                    evidence_reference=d["source_url"],
                    confidence=base_conf,
                    created_at=now,
                )
        elif dtype not in {"community_reference", "standard"}:
            referenced_cwes = sorted(set(re.findall(r"\bCWE-\d+\b", d["body"].upper())))
            referenced_cves = sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", d["body"].upper())))
            if referenced_cwes or referenced_cves:
                g_nid = _upsert_node(
                    nodes_map,
                    "guidance",
                    d["id"],
                    f"{d['title']} :: {d['section']}",
                    {"source_url": d["source_url"], "source_id": d["source_id"], "trust_tier": tier},
                )
                for ref_cwe in referenced_cwes:
                    cwe_nid = _upsert_node(nodes_map, "cwe", ref_cwe, ref_cwe, {})
                    _add_edge(
                        edges_map,
                        src_id=cwe_nid,
                        relationship_type="REFERENCES",
                        dst_id=g_nid,
                        source_id=d["source_id"],
                        snapshot_id=d["snapshot_id"],
                        evidence_reference=d["source_url"],
                        confidence=base_conf,
                        created_at=now,
                    )
                for ref_cve in referenced_cves:
                    cve_nid = _upsert_node(nodes_map, "cve", ref_cve, ref_cve, {})
                    _add_edge(
                        edges_map,
                        src_id=cve_nid,
                        relationship_type="REFERENCES",
                        dst_id=g_nid,
                        source_id=d["source_id"],
                        snapshot_id=d["snapshot_id"],
                        evidence_reference=d["source_url"],
                        confidence=base_conf,
                        created_at=now,
                    )
        elif dtype == "community_reference":
            adv_nid = _upsert_node(
                nodes_map,
                "advisory",
                d["id"],
                d["title"],
                {"source_url": d["source_url"], "source_id": d["source_id"], "trust_tier": tier},
            )
            for ref_cve in sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", d["body"].upper()))):
                cve_nid = _upsert_node(nodes_map, "cve", ref_cve, ref_cve, {})
                _add_edge(
                    edges_map,
                    src_id=adv_nid,
                    relationship_type="TRACKED_BY_ADVISORY",
                    dst_id=cve_nid,
                    source_id=d["source_id"],
                    snapshot_id=d["snapshot_id"],
                    evidence_reference=d["source_url"],
                    confidence=base_conf,
                    created_at=now,
                )

        # Only validated explicit source-backed identifiers become overlay edges.
        # Unsupported extracted relationships remain in the document provenance.
        for rel in relations.get("relationships", []):
            target = rel.get("target", "")
            relationship = rel.get("relationship_type")
            if relationship not in DOCUMENT_OVERLAY_RELATIONSHIPS or not rel.get("evidence") or target not in d["body"]:
                continue
            target_type = None
            for pattern, node_type in ((r"CWE-\d+", "cwe"), (r"CVE-\d{4}-\d{4,}", "cve"), (r"CAPEC-\d+", "capec"), (r"(?:T|M|TA)\d+(?:\.\d+)?", "attack")):
                if re.fullmatch(pattern, target):
                    target_type = node_type; break
            if target_type is None:
                continue
            target_id = _upsert_node(nodes_map, target_type, target, target, {})
            document_id = _upsert_node(nodes_map, "control" if dtype == "standard" else "guidance", d["id"], d["title"], {"source_url": d["source_url"], "trust_tier": tier})
            src_id, dst_id = (target_id, document_id) if relationship in {"REMEDIATED_BY", "VERIFIED_BY_CONTROL"} else (document_id, target_id)
            _add_edge(edges_map, src_id=src_id, relationship_type=relationship, dst_id=dst_id, source_id=d["source_id"], snapshot_id=d["snapshot_id"], evidence_reference=d["source_url"], confidence=base_conf, created_at=now)


def _sync_graph_tables(
    db: sqlite3.Connection,
    nodes_map: dict[str, tuple[str, str, str, str]],
    edges_map: dict[str, tuple[str, str, str, str, str, str, str, float, str]],
    resource_check: Callable[[int], None] | None = None,
) -> None:
    """Synchronize graph_nodes and graph_edges atomically inside the caller's transaction."""
    # Keep unchanged graph rows and their creation times. Replacing a million-edge
    # graph needlessly rewrites its indexes/journal on every small source update.
    if resource_check is not None:
        size = sum(len(json.dumps(row,ensure_ascii=False).encode()) for row in nodes_map.values())
        size += sum(len(json.dumps(row,ensure_ascii=False).encode()) for row in edges_map.values())
        resource_check(size*8+(len(nodes_map)+len(edges_map))*256+2097152)
    db.execute("CREATE TEMP TABLE IF NOT EXISTS desired_graph_nodes(id TEXT PRIMARY KEY) WITHOUT ROWID")
    db.execute("CREATE TEMP TABLE IF NOT EXISTS desired_graph_edges(id TEXT PRIMARY KEY) WITHOUT ROWID")
    db.execute("DELETE FROM desired_graph_nodes")
    db.execute("DELETE FROM desired_graph_edges")
    db.executemany("INSERT INTO desired_graph_nodes VALUES(?)", ((k,) for k in nodes_map))
    db.executemany("INSERT INTO desired_graph_edges VALUES(?)", ((k,) for k in edges_map))
    db.execute("DELETE FROM graph_edges WHERE NOT EXISTS (SELECT 1 FROM desired_graph_edges d WHERE d.id=graph_edges.edge_id)")
    db.execute("DELETE FROM graph_nodes WHERE NOT EXISTS (SELECT 1 FROM desired_graph_nodes d WHERE d.id=graph_nodes.node_id)")
    db.executemany(
        "INSERT INTO graph_nodes VALUES(?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET label=excluded.label,metadata_json=excluded.metadata_json WHERE graph_nodes.label!=excluded.label OR graph_nodes.metadata_json!=excluded.metadata_json",
        nodes_map.values(),
    )
    db.executemany("INSERT OR IGNORE INTO graph_edges VALUES(?,?,?,?,?,?,?,?,?)", edges_map.values())
    db.execute("DROP TABLE desired_graph_nodes")
    db.execute("DROP TABLE desired_graph_edges")
    if db.execute("PRAGMA foreign_key_check(graph_edges)").fetchall():
        raise ValueError("Graph foreign key validation failed")


def build_document_graph(
    kdb: sqlite3.Connection,
    *,
    preserve_created_from: Path | None = None,
    resource_check: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """Build or refresh bounded document-derived graph nodes/edges inside a knowledge store."""
    if resource_check is not None:
        resource_check(1048576)
    kdb.executescript(_DOCUMENT_GRAPH_DDL)
    now = utcnow()
    nodes_map: dict[str, tuple[str, str, str, str]] = {}
    edges_map: dict[str, tuple[str, str, str, str, str, str, str, float, str]] = {}
    _collect_document_graph_rows(kdb, nodes_map, edges_map, now)
    if preserve_created_from is not None and preserve_created_from.is_file() and edges_map:
        uri = preserve_created_from.resolve().as_uri() + "?mode=ro"
        pconn = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            ptables = {r[0] for r in pconn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "graph_edges" in ptables:
                edge_ids = list(edges_map)
                for start in range(0, len(edge_ids), 400):
                    batch = json.dumps(edge_ids[start : start + 400])
                    for eid, ts in pconn.execute(
                        "SELECT edge_id, created_at FROM graph_edges WHERE edge_id IN (SELECT value FROM json_each(?))",
                        (batch,),
                    ):
                        row = edges_map.get(eid)
                        if row is not None:
                            edges_map[eid] = (*row[:8], ts)
        finally:
            pconn.close()
    _sync_graph_tables(kdb, nodes_map, edges_map, resource_check)
    return {"node_count": len(nodes_map), "edge_count": len(edges_map)}


def _is_document_overlay_edge(row: sqlite3.Row) -> bool:
    """Identify parent document-derived edges superseded by an active knowledge overlay."""
    if row["relationship_type"] in DOCUMENT_OVERLAY_RELATIONSHIPS:
        return True
    ref = str(row["evidence_reference"] or "")
    return not ref.startswith(("assertion:", "kev:", "advisory:"))


def _node_dict(row: sqlite3.Row, hop: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "node_id": row["node_id"],
        "node_type": row["node_type"],
        "label": row["label"],
        "metadata": json.loads(row["metadata_json"]),
    }
    if hop is not None:
        out["hop"] = hop
    return out


def _resolve_root_nodes(db: sqlite3.Connection, cleaned: str) -> list[sqlite3.Row]:
    """Resolve graph root nodes via indexed node_type/label lookups before broad fallback scans."""
    exact_id = db.execute("SELECT * FROM graph_nodes WHERE node_id=?", (cleaned,)).fetchall()
    if exact_id:
        return exact_id

    upper = cleaned.upper()
    lower = cleaned.lower()
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", upper):
        rows = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='cve' AND label=? ORDER BY node_id LIMIT 10",
            (upper,),
        ).fetchall()
        if rows:
            return rows
    elif re.fullmatch(r"CWE-\d+", upper):
        rows = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='cwe' AND label=? ORDER BY node_id LIMIT 10",
            (upper,),
        ).fetchall()
        if rows:
            return rows
    elif re.fullmatch(r"CAPEC-\d+", upper):
        rows = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='capec' AND (label=? OR (label >= ? AND label < ?)) "
            "ORDER BY label, node_id LIMIT 10",
            (upper, f"{upper}:", f"{upper};"),
        ).fetchall()
        if rows:
            return rows
    elif re.fullmatch(r"(?:TA|T|M)\d+(?:\.\d+)?", upper):
        rows = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='attack' AND (label=? OR (label >= ? AND label < ?)) "
            "ORDER BY label, node_id LIMIT 10",
            (upper, f"{upper}:", f"{upper};"),
        ).fetchall()
        if rows:
            return rows
    elif re.fullmatch(r"(?:GHSA-[A-Z0-9-]+|PYSEC-\d{4}-\d+)", upper):
        rows = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='advisory' AND lower(label)=? ORDER BY label, node_id LIMIT 10",
            (lower,),
        ).fetchall()
        if rows:
            return rows

    # Search smaller curated/advisory tables cleanly via graph_nodes_type index before 220k product / 335k CVE nodes.
    roots: list[sqlite3.Row] = []
    for ntype in ("cwe", "capec", "attack", "advisory", "kev", "control", "guidance"):
        roots.extend(
            db.execute(
                "SELECT * FROM graph_nodes WHERE node_type=? AND lower(label)=? ORDER BY label, node_id LIMIT 10",
                (ntype, lower),
            ).fetchall()
        )
    if not roots:
        roots = db.execute(
            "SELECT * FROM graph_nodes WHERE node_type='product' AND (lower(label)=? OR lower(label) LIKE ?) "
            "ORDER BY label, node_id LIMIT 10",
            (lower, f"%/{lower}"),
        ).fetchall()
    if not roots:
        for ntype in ("cwe", "capec", "attack", "advisory", "kev", "control", "guidance", "product"):
            roots.extend(
                db.execute(
                    "SELECT * FROM graph_nodes WHERE node_type=? AND lower(label) LIKE ? ORDER BY label, node_id LIMIT 5",
                    (ntype, f"{lower}%"),
                ).fetchall()
            )
            if len(roots) >= 5:
                break
    return sorted(roots, key=lambda r: (r["node_type"], r["label"], r["node_id"]))[:10]


_DOC_OWNED_NODE_TYPES = frozenset({"guidance", "control", "capec", "attack"})


def get_related_evidence(
    db: sqlite3.Connection,
    identifier: str,
    depth: int = 1,
    limit: int = 25,
    *,
    knowledge_db: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Bounded read-only BFS over provenance-backed evidence graph relationships."""
    cleaned = identifier.strip()
    if not cleaned or len(cleaned) > 256:
        raise ValueError("Valid graph identifier (1..256 chars) required")
    if isinstance(depth, bool) or not 1 <= depth <= MAX_GRAPH_DEPTH:
        raise ValueError(f"depth must be between 1 and {MAX_GRAPH_DEPTH}")
    if isinstance(limit, bool) or not 1 <= limit <= MAX_GRAPH_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_GRAPH_LIMIT}")

    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    kdb = knowledge_db if knowledge_db is not None and knowledge_db is not db else None
    has_k_overlay = False
    if kdb is not None:
        ktables = {r[0] for r in kdb.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        has_k_overlay = "graph_nodes" in ktables and "graph_edges" in ktables

    if ("graph_nodes" not in tables or "graph_edges" not in tables) and not has_k_overlay:
        return {
            "identifier": identifier,
            "depth": depth,
            "limit": limit,
            "status": "no_evidence",
            "matched_roots": [],
            "nodes": [],
            "edges": [],
            "truncated": False,
            "exposure": "unknown",
            "limitations": ["Evidence graph tables unavailable in this schema snapshot."],
        }

    root_by_id: dict[str, sqlite3.Row] = {}
    if "graph_nodes" in tables and "graph_edges" in tables:
        for row in _resolve_root_nodes(db, cleaned):
            if has_k_overlay and row["node_type"] in _DOC_OWNED_NODE_TYPES:
                continue
            root_by_id[row["node_id"]] = row
    if has_k_overlay and kdb is not None:
        for row in _resolve_root_nodes(kdb, cleaned):
            nid = row["node_id"]
            if nid not in root_by_id or row["node_type"] in _DOC_OWNED_NODE_TYPES:
                root_by_id[nid] = row
    roots = sorted(root_by_id.values(), key=lambda r: (r["node_type"], r["label"], r["node_id"]))[:10]

    if not roots:
        return {
            "identifier": identifier,
            "depth": depth,
            "limit": limit,
            "status": "no_evidence",
            "matched_roots": [],
            "nodes": [],
            "edges": [],
            "truncated": False,
            "exposure": "unknown",
            "limitations": [
                f"No graph node found matching '{cleaned}'.",
                "Graph edges are derived strictly from ingested source provenance, never semantic similarity.",
            ],
        }

    visited_nodes: dict[str, dict[str, Any]] = {}
    collected_edges: dict[str, dict[str, Any]] = {}
    queue: deque[tuple[str, int]] = deque()
    roots = roots[:limit]
    for root in roots:
        nid = root["node_id"]
        if nid not in visited_nodes:
            visited_nodes[nid] = _node_dict(root, hop=0)
            queue.append((nid, 0))

    truncated = False
    candidate_scan_truncated = False
    edge_scan_cap = max(limit + 1, 200)
    has_struct_graph = "graph_nodes" in tables and "graph_edges" in tables
    while queue:
        current_id, hop = queue.popleft()
        if hop >= depth:
            continue
        raw_incident: list[sqlite3.Row] = []
        # Split src_id and dst_id probes so SQLite uses graph_edges_src / graph_edges_dst
        # without full-scanning and disk-sorting 70k+ edges on high-degree CWE hubs.
        for relationship in sorted(VALID_RELATIONSHIPS):
            combined_rel: list[sqlite3.Row] = []
            seen_rel_eids: set[str] = set()
            if has_struct_graph and not (has_k_overlay and relationship in DOCUMENT_OVERLAY_RELATIONSHIPS):
                s_out = db.execute(
                    "SELECT * FROM graph_edges WHERE src_id=? AND relationship_type=? ORDER BY rowid LIMIT ?",
                    (current_id, relationship, edge_scan_cap + 1),
                ).fetchall()
                s_in = db.execute(
                    "SELECT * FROM graph_edges WHERE dst_id=? AND src_id!=? AND relationship_type=? ORDER BY rowid LIMIT ?",
                    (current_id, current_id, relationship, edge_scan_cap + 1),
                ).fetchall()
                candidate_scan_truncated |= len(s_out) > edge_scan_cap or len(s_in) > edge_scan_cap
                for row in s_out[:edge_scan_cap] + s_in[:edge_scan_cap]:
                    if has_k_overlay and _is_document_overlay_edge(row):
                        continue
                    eid = row["edge_id"]
                    if eid not in seen_rel_eids:
                        seen_rel_eids.add(eid)
                        combined_rel.append(row)
            if has_k_overlay and kdb is not None:
                k_out = kdb.execute(
                    "SELECT * FROM graph_edges WHERE src_id=? AND relationship_type=? ORDER BY rowid LIMIT ?",
                    (current_id, relationship, edge_scan_cap + 1),
                ).fetchall()
                k_in = kdb.execute(
                    "SELECT * FROM graph_edges WHERE dst_id=? AND src_id!=? AND relationship_type=? ORDER BY rowid LIMIT ?",
                    (current_id, current_id, relationship, edge_scan_cap + 1),
                ).fetchall()
                candidate_scan_truncated |= len(k_out) > edge_scan_cap or len(k_in) > edge_scan_cap
                for row in k_out[:edge_scan_cap] + k_in[:edge_scan_cap]:
                    eid = row["edge_id"]
                    if eid not in seen_rel_eids:
                        seen_rel_eids.add(eid)
                        combined_rel.append(row)
            combined_rel.sort(key=lambda row: (-float(row["confidence"]), row["edge_id"]))
            raw_incident.extend(combined_rel[: limit + 1])

        # Interleave relationship types round-robin so high-fanout edges (e.g. many CPEs)
        # do not starve KEV, CWE, advisory, or remediation links under bounded limits.
        per_type_idx: dict[str, int] = {}
        stratified: list[tuple[int, str, float, str, sqlite3.Row]] = []
        for row in raw_incident:
            rtype = row["relationship_type"]
            ridx = per_type_idx.get(rtype, 0)
            per_type_idx[rtype] = ridx + 1
            stratified.append((ridx, rtype, -float(row["confidence"]), row["edge_id"], row))
        stratified.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
        incident = [item[4] for item in stratified]

        selected_edges: list[tuple[sqlite3.Row, str]] = []
        needed_node_ids: list[str] = []
        seen_needed: set[str] = set()
        projected_nodes = len(visited_nodes)
        for edge in incident:
            if len(collected_edges) >= limit or projected_nodes >= limit:
                truncated = True
                break
            eid = edge["edge_id"]
            other_id = edge["dst_id"] if edge["src_id"] == current_id else edge["src_id"]
            if other_id not in visited_nodes and other_id not in seen_needed:
                if projected_nodes >= limit:
                    truncated = True
                    break
                seen_needed.add(other_id)
                needed_node_ids.append(other_id)
                projected_nodes += 1
            selected_edges.append((edge, other_id))
            if len(collected_edges) + len(selected_edges) >= limit and other_id in visited_nodes:
                # Note: stop adding further edges once edge budget would overflow.
                pass

        nodes_by_id: dict[str, sqlite3.Row] = {}
        for start in range(0, len(needed_node_ids), 200):
            batch_json = json.dumps(needed_node_ids[start : start + 200])
            if has_struct_graph:
                for nrow in db.execute("SELECT * FROM graph_nodes WHERE node_id IN (SELECT value FROM json_each(?))", (batch_json,)):
                    if has_k_overlay and nrow["node_type"] in _DOC_OWNED_NODE_TYPES:
                        continue
                    nodes_by_id[nrow["node_id"]] = nrow
            if has_k_overlay and kdb is not None:
                for nrow in kdb.execute("SELECT * FROM graph_nodes WHERE node_id IN (SELECT value FROM json_each(?))", (batch_json,)):
                    nid = nrow["node_id"]
                    if nid not in nodes_by_id or nrow["node_type"] in _DOC_OWNED_NODE_TYPES:
                        nodes_by_id[nid] = nrow

        for edge, other_id in selected_edges:
            if len(collected_edges) >= limit:
                truncated = True
                break
            eid = edge["edge_id"]
            if eid not in collected_edges:
                collected_edges[eid] = {
                    "edge_id": eid,
                    "src_id": edge["src_id"],
                    "relationship_type": edge["relationship_type"],
                    "dst_id": edge["dst_id"],
                    "source_id": edge["source_id"],
                    "snapshot_id": edge["snapshot_id"],
                    "evidence_reference": edge["evidence_reference"],
                    "confidence": edge["confidence"],
                    "created_at": edge["created_at"],
                }
            if other_id not in visited_nodes:
                if len(visited_nodes) >= limit:
                    truncated = True
                    break
                other_row = nodes_by_id.get(other_id)
                if other_row is not None:
                    visited_nodes[other_id] = _node_dict(other_row, hop=hop + 1)
                    queue.append((other_id, hop + 1))
        if truncated:
            break

    nodes_out = sorted(visited_nodes.values(), key=lambda n: (n["hop"], n["node_type"], n["label"], n["node_id"]))
    edges_out = sorted(collected_edges.values(), key=lambda e: (e["relationship_type"], -e["confidence"], e["edge_id"]))
    return {
        "identifier": identifier,
        "depth": depth,
        "limit": limit,
        "status": "ok",
        "matched_roots": [_node_dict(r) for r in roots],
        "nodes": nodes_out,
        "edges": edges_out,
        "truncated": truncated or candidate_scan_truncated,
        "candidate_scan_truncated": candidate_scan_truncated,
        "candidate_scan_limit_per_direction_and_relationship": edge_scan_cap,
        "ordering_scope": "bounded_candidates",
        "exposure": "unknown",
        "limitations": [
            "Incident candidates use stable row order within this immutable snapshot; confidence ordering applies within the bounded candidate window, not globally across omitted edges.",
            "Graph relationships reflect documented source cross-references only; edges are never inferred from vector similarity.",
            "Graph connectivity never establishes exploitability, attack-path feasibility, or target exposure.",
        ],
    }


def verify_graph_integrity(db: sqlite3.Connection) -> dict[str, Any]:
    """Validate referential integrity and edge provenance completeness in the evidence graph."""
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "graph_nodes" not in tables or "graph_edges" not in tables:
        return {"valid": False, "error": "missing_graph_tables"}
    fk_violations = db.execute("PRAGMA foreign_key_check(graph_edges)").fetchall()
    dangling = db.execute(
        "SELECT count(*) FROM graph_edges e "
        "LEFT JOIN graph_nodes ns ON ns.node_id=e.src_id "
        "LEFT JOIN graph_nodes nd ON nd.node_id=e.dst_id "
        "LEFT JOIN snapshots s ON s.id=e.snapshot_id "
        "WHERE ns.node_id IS NULL OR nd.node_id IS NULL OR s.id IS NULL OR s.active!=1 OR s.status!='ready' OR e.source_id!=s.source_id"
    ).fetchone()[0]
    node_count = db.execute("SELECT count(*) FROM graph_nodes").fetchone()[0]
    edge_count = db.execute("SELECT count(*) FROM graph_edges").fetchone()[0]
    by_type = {r[0]: r[1] for r in db.execute("SELECT node_type, count(*) FROM graph_nodes GROUP BY node_type ORDER BY node_type")}
    by_rel = {
        r[0]: r[1]
        for r in db.execute("SELECT relationship_type, count(*) FROM graph_edges GROUP BY relationship_type ORDER BY relationship_type")
    }
    return {
        "valid": len(fk_violations) == 0 and dangling == 0,
        "node_count": node_count,
        "edge_count": edge_count,
        "by_node_type": by_type,
        "by_relationship_type": by_rel,
        "dangling_edges": dangling,
        "fk_violations": len(fk_violations),
    }
