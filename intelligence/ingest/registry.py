from __future__ import annotations

from dataclasses import dataclass, fields, MISSING
from pathlib import Path
from typing import Any
import json
import re
from urllib.parse import urlsplit

import yaml

from ..common import ROOT, file_digest

VALID_TRUST_TIERS = frozenset({"tier_1_authoritative", "tier_2_community", "tier_3_unverified"})


@dataclass(frozen=True)
class Source:
    source_id: str
    enabled: bool
    canonical_url: str
    allowed_hosts: list[str]
    revision: str | None
    license_url: str
    license_review: str
    license: str | None
    attribution: str
    size_limit: int
    parser: str
    update_policy: str
    trust_tier: str = "tier_1_authoritative"
    unpacked_size_limit: int | None = None
    storage_role: str = "structured"
    document_licenses: tuple[str, ...] = ()
    acquisition_approved: bool = True

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,95}", self.source_id):
            raise ValueError("Invalid source identifier")
        if self.storage_role not in {"structured", "knowledge"}:
            raise ValueError("Invalid source storage role")
        if self.trust_tier not in VALID_TRUST_TIERS:
            raise ValueError(f"Unsupported trust tier: {self.trust_tier}")
        if self.size_limit <= 0:
            raise ValueError(f"Invalid size_limit for {self.source_id}")
        if self.unpacked_size_limit is not None and self.unpacked_size_limit <= 0:
            raise ValueError(f"Invalid unpacked_size_limit for {self.source_id}")

    def effective_unpacked_limit(self, global_limit: int) -> int:
        """Return this source's unpacked byte ceiling or fall back to the global cap."""
        return int(self.unpacked_size_limit) if self.unpacked_size_limit is not None else int(global_limit)


def default_sources_path() -> Path:
    candidate = ROOT / "sources.yaml"
    if candidate.exists():
        return candidate
    fallback = ROOT / "memory" / "rag" / "sources.yaml"
    return fallback if fallback.exists() else candidate


class Registry:
    def __init__(self, path: Path | None = None) -> None:
        resolved_path = default_sources_path() if path is None else path
        value = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
        if value["schema_version"] != 1:
            raise ValueError("Unsupported source registry")
        self.limits: dict[str, Any] = value["limits"]
        self.sources = {s["source_id"]: Source(**s) for s in value["sources"]}
        self.prepared_sources: dict[str, Source] = {}
        self.prepared_revisions: dict[str, dict[str, list[str]]] = {}
        self.prepared_hosts: dict[str, list[str]] = {}
        self.prepared_error: str | None = None
        extra = value.get("prepared_source_registry")
        if extra:
            try:
                self._load_prepared(resolved_path, value, extra)
            except (ValueError, OSError, KeyError, TypeError) as exc:
                # Serving immutable artifacts/base sources remains possible;
                # affected prepared ingestion fails closed at its purpose check.
                self.prepared_error = str(exc)

    def _load_prepared(self, path: Path, value: dict[str, Any], extra: str) -> None:
        base_root = path.parent.resolve()
        allow_repo_fallback = base_root == (ROOT / "memory" / "rag").resolve()

        def contained(relative: str, err_msg: str) -> Path:
            result = (base_root / relative).resolve()
            if result.is_relative_to(base_root) and result.exists():
                return result
            if allow_repo_fallback:
                repo_base = ROOT.resolve()
                alt = (repo_base / relative).resolve()
                if alt.is_relative_to(repo_base):
                    return alt
            if not result.is_relative_to(base_root):
                raise ValueError(err_msg)
            return result

        approval_path = contained(
            value["prepared_source_approval"],
            "Prepared approval must remain within configuration root",
        )
        if file_digest(approval_path) != value["prepared_source_approval_sha256"]:
            raise ValueError("Prepared owner approval integrity mismatch")
        approval = json.loads(approval_path.read_text(encoding="utf-8"))
        if approval.get("schema_version") != 1 or not approval.get("authorization"):
            raise ValueError("Missing prepared owner approval")
        extra_path = contained(
            extra,
            "Prepared registry must stay inside the configuration directory",
        )
        prepared = json.loads(extra_path.read_text(encoding="utf-8"))
        if set(prepared) != {"schema_version", "provenance", "sources"} or type(prepared["schema_version"]) is not int or prepared["schema_version"] != 1 or not isinstance(prepared["provenance"], str) or not isinstance(prepared["sources"], list):
            raise ValueError("Unsupported prepared source registry")
        if file_digest(extra_path) != approval["registry_sha256"]:
            raise ValueError("Prepared registry is not the owner-approved input")
        accepted = {}; revisions = {}; hosts = {}
        for row in prepared["sources"]:
            allowed = {f.name for f in fields(Source)} - {"acquisition_approved"}
            required = {f.name for f in fields(Source) if f.default is MISSING and f.default_factory is MISSING}
            if not isinstance(row, dict) or set(row) - allowed or not required <= set(row):
                raise ValueError("Prepared source fields")
            for key in ("enabled",):
                if type(row[key]) is not bool:raise ValueError("Prepared boolean type")
            for key in ("size_limit", "unpacked_size_limit"):
                if key in row and row[key] is not None and (type(row[key]) is not int or row[key] < 1):raise ValueError("Prepared resource type")
            for key in allowed - {"enabled", "size_limit", "unpacked_size_limit", "allowed_hosts", "document_licenses"}:
                if key in row and not isinstance(row[key], str):raise ValueError("Prepared text type")
            for key in ("allowed_hosts", "document_licenses"):
                if key in row and (not isinstance(row[key], list) or any(not isinstance(s, str) or not s for s in row[key])):raise ValueError("Prepared list type")
            sid = row["source_id"]
            if sid in accepted:raise ValueError("Duplicate prepared source")
            binding = approval["sources"].get(sid)
            if not binding or row != binding["definition"]:raise ValueError("Unapproved prepared source identity or constraints")
            for key in ("canonical_url", "license_url"):
                url = urlsplit(row[key])
                if url.scheme != "https" or not url.hostname or url.username or url.password:raise ValueError("Prepared HTTPS identity required")
            if row.get("storage_role") != "knowledge" or row["parser"] != "prepared_jsonl" or row["allowed_hosts"] or row["license_review"] != "reviewed" or not row["revision"] or not row["license"]:
                raise ValueError("Prepared approval is offline knowledge only")
            accepted[sid] = Source(**row, acquisition_approved=False)
            revs = binding["revisions"]
            if not isinstance(revs, dict) or not revs or any(not isinstance(k,str) or not k or not isinstance(v,list) or not v or any(not isinstance(l,str) or not l for l in v) for k,v in revs.items()):raise ValueError("Prepared immutable revision membership missing")
            revisions[sid] = revs
            approved_hosts = binding['provenance_hosts']
            if not isinstance(approved_hosts,list) or not approved_hosts or any(not isinstance(h,str) or not h for h in approved_hosts):raise ValueError('Prepared provenance host binding missing')
            hosts[sid] = approved_hosts
        if set(accepted) != set(approval["sources"]):raise ValueError("Prepared approved source set mismatch")
        self.prepared_sources = accepted
        self.prepared_revisions = revisions
        self.prepared_hosts = hosts
        for sid, source in accepted.items():
            self.sources.setdefault(sid, source)  # Never elevate base acquisition approval.

    def approved(self, source_id: str, *, purpose: str = "acquire") -> Source:
        if purpose not in {"acquire", "prepared"}:raise ValueError("Unknown approval purpose")
        if purpose == "prepared":
            if self.prepared_error or source_id not in self.prepared_sources:raise PermissionError("Prepared approval unavailable: " + (self.prepared_error or source_id))
            return self.prepared_sources[source_id]
        source = self.sources[source_id]
        if not source.acquisition_approved:raise PermissionError("Offline approval does not authorize acquisition")
        if not source.enabled or source.license_review != "reviewed" or not source.license:
            raise PermissionError(f"Source {source_id} disabled or terms not reviewed")
        return source

    def approve_record(self, source_id: str, revision: str, license: str, url: str | None = None) -> Source:
        source = self.approved(source_id, purpose="prepared")
        if license not in self.prepared_revisions[source_id].get(revision, []):
            raise PermissionError("Unapproved immutable prepared revision/license")
        if url is not None and urlsplit(url).hostname not in self.prepared_hosts.get(source_id,[]):
            raise PermissionError('Unapproved prepared provenance host')
        return source
