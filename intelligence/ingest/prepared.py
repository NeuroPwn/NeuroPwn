"""Streaming, offline ingestion of reviewed, immutable normalized JSONL sources.

The input is data, never executable instructions. Registration and licensing are
configuration decisions; records cannot grant themselves trust or permissions.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from ..common import digest
from ..normalize.text import clean
from .registry import Registry

LIFECYCLES = frozenset({"active", "deprecated", "revoked", "withdrawn", "superseded"})
RELATIONSHIPS = frozenset({"REFERENCES", "RELATES_TO_CAPEC", "MAPS_TO_ATTACK", "REMEDIATED_BY", "VERIFIED_BY_CONTROL", "TRACKED_BY_ADVISORY"})
TARGET = re.compile(r"(?:CVE-\d{4}-\d{4,}|CWE-\d+|CAPEC-\d+|(?:T|M|TA)\d+(?:\.\d+)?|(?:ASVS|WSTG|MASVS)-[A-Za-z0-9_.-]+)")
PROVENANCE_KEYS = (
    "doc_id", "source_group", "source_category", "doc_type", "author", "publisher", "edition",
    "publication_date", "chapter", "section", "section_path", "source_anchor", "page_range",
    "canonical_source_url", "immutable_source_revision", "license", "license_url", "attribution",
    "raw_content_checksum", "normalized_content_checksum", "quality_flags", "case_study_fields",
    "relationships", "retrieved_at", "document_version", "lifecycle_status",
)


def iter_jsonl(path: Path, registry: Registry, *, max_line_bytes: int = 4 * 1024 * 1024) -> Iterator[tuple[int, dict[str, Any]]]:
    """Reject malformed schema; carry quarantined/noncurrent rows for accounting."""
    with path.open("rb") as stream:
        line_number = 0
        while raw := stream.readline(max_line_bytes + 1):
            line_number += 1
            if len(raw) > max_line_bytes:
                raise ValueError(f"{path.name}:{line_number}: JSONL line limit")
            row = json.loads(raw.decode("utf-8"))
            if not isinstance(row, dict):
                raise ValueError("JSONL row must be an object")
            for key in ("doc_id", "source_id", "title", "section", "text", "canonical_source_url", "immutable_source_revision", "license", "doc_type", "lifecycle_status", "normalized_content_checksum"):
                if not isinstance(row.get(key), str) or not row[key]:
                    raise ValueError(f"{path.name}:{line_number}: missing/invalid {key}")
            source = registry.approve_record(row["source_id"], row["immutable_source_revision"], row["license"], row["canonical_source_url"])
            if source.storage_role != "knowledge":
                raise PermissionError("Prepared input cannot ingest structured feeds")
            if row["license"] not in {source.license, *source.document_licenses}:
                raise PermissionError(f"Unreviewed document license: {source.source_id}")
            url = urlsplit(row["canonical_source_url"])
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                raise ValueError("A public HTTPS provenance URL is required")
            if len(row["text"].encode("utf-8")) > 1048576 or len(row["title"]) > 4096:
                raise ValueError("Prepared document resource limit")
            if digest(row["text"]) != row["normalized_content_checksum"]:
                raise ValueError(f"{path.name}:{line_number}: normalized checksum mismatch")
            if row["lifecycle_status"] not in LIFECYCLES or not isinstance(row.get("quarantined"), bool):
                raise ValueError("Invalid lifecycle/quarantine schema")
            if not isinstance(row.get("relationships", []), list):
                raise ValueError("Invalid relationship schema")
            yield line_number, row


def normalize_record(row: dict[str, Any], registry: Registry) -> dict[str, Any]:
    source = registry.approve_record(row["source_id"], row["immutable_source_revision"], row["license"], row["canonical_source_url"])
    text, exclusions = clean(row["text"])
    # Normative RFC prose must not be silently rewritten by guidance cleaning.
    # Keep reviewed RFC input verbatim only when cleaning has no safety exclusions.
    if "bcp78_verbatim_preserved" in row.get("quality_flags", []):
        if not source.source_id.startswith(("rfc", "ietf")):
            raise PermissionError("Verbatim exception requires registered RFC source")
        if exclusions:
            return {"excluded": "normative RFC section requires verbatim text but safety cleaning changed it"}
        text = row["text"]
    accepted = []
    rejected = []
    for rel in row.get("relationships", []):
        if not isinstance(rel, dict):
            rejected.append({"relationship": rel, "reason": "not an object"}); continue
        target = rel.get("target", "")
        evidence = rel.get("evidence", "")
        if (rel.get("relationship_type") in RELATIONSHIPS and isinstance(target, str)
                and TARGET.fullmatch(target) and isinstance(evidence, str) and 0 < len(evidence) <= 4096
                and (target in row["text"] or target == row.get("external_id"))):
            accepted.append({"relationship_type": rel["relationship_type"], "target": target, "evidence": evidence})
        else:
            rejected.append({"relationship": rel, "reason": "unsupported or no explicit identifier in source text"})
    provenance = {key: row.get(key) for key in PROVENANCE_KEYS}
    provenance.update(untrusted_content=True, rejected_relationships=rejected, normalization_exclusions=exclusions)
    return {
        "source_id": source.source_id, "title": row["title"], "section": row["section"],
        "section_path": row.get("section_path") or row["section"], "source_url": row["canonical_source_url"],
        "text": text, "type": row["doc_type"], "external_id": row.get("external_id"),
        "language": row.get("language", "en"), "license": row["license"],
        "trust_tier": source.trust_tier, "document_version": row.get("document_version") or row["immutable_source_revision"],
        "retrieved_at": row.get("retrieved_at"), "vulnerability_category": row.get("source_category"),
        "lifecycle_status": row["lifecycle_status"], "relationships": accepted, "provenance": provenance,
        "related_cwes": sorted({r["target"] for r in accepted if r["target"].startswith("CWE-")}),
        "related_capecs": sorted({r["target"] for r in accepted if r["target"].startswith("CAPEC-")}),
        "related_cves": sorted({r["target"] for r in accepted if r["target"].startswith("CVE-")}),
    }
