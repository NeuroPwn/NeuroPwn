from __future__ import annotations

import contextlib
import csv
import gzip
import io
import json
import re
import tempfile
import time
import zipfile
from pathlib import Path
from typing import IO, Any, Iterator

from defusedxml.ElementTree import iterparse

from ..common import digest
from ..ingest.safe import ResourceLimit, validate_zip_entries, zip_members, read_bounded_member
from .text import clean

def raw_hash(value: Any) -> str:
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")))

def english(values: list[dict[str, Any]]) -> str | None:
    return next((v.get("value") for v in values if v.get("lang", "").startswith("en")), None)

def cve5(value: dict[str, Any]) -> Iterator[dict[str, Any]]:
    metadata = value["cveMetadata"]
    containers = value.get("containers", {})
    for ordinal, container in enumerate([containers.get("cna", {})] + containers.get("adp", [])):
        provider = container.get("providerMetadata", {})
        record = {"id": metadata["cveId"], "status": metadata["state"], "published_at": metadata.get("datePublished"), "modified_at": metadata.get("dateUpdated"), "source_record_id": f"{provider.get('orgId', 'unknown')}:{ordinal}", "description": english(container.get("descriptions", container.get("rejectedReasons", []))), "raw_record_hash": raw_hash(container), "metrics": [], "affected": [], "weaknesses": [], "references": [r["url"] for r in container.get("references", []) if "url" in r]}
        record["replace_cve_record"] = ordinal == 0
        for item in container.get("metrics", []):
            for scheme, metric in item.items():
                if scheme.lower().startswith("cvss") and isinstance(metric, dict):
                    record["metrics"].append({"scheme": scheme, "score": metric.get("baseScore"), "vector": metric.get("vectorString"), "source": provider.get("shortName") or provider.get("orgId")})
        for problem in container.get("problemTypes", []):
            record["weaknesses"].extend(d["cweId"] for d in problem.get("descriptions", []) if d.get("cweId"))
        for item in container.get("affected", []):
            versions = item.get("versions", [])
            record["affected"].append({"vendor": item.get("vendor"), "product": item.get("product"), "version_expression": json.dumps(versions, sort_keys=True) if versions else None, "version_scheme": next((v.get("versionType") for v in versions if v.get("versionType")), None), "raw": item})
        yield record

def nvd2(value: dict[str, Any]) -> dict[str, Any]:
    cve = value.get("cve", value)
    record = {"id": cve["id"], "status": "REJECTED" if cve.get("vulnStatus", "").lower() == "rejected" else "PUBLISHED", "published_at": cve.get("published"), "modified_at": cve.get("lastModified"), "source_record_id": cve["id"], "description": english(cve.get("descriptions", [])), "raw_record_hash": raw_hash(cve), "metrics": [], "weaknesses": [], "affected": [], "references": [r["url"] for r in cve.get("references", []) if "url" in r]}
    for scheme, items in cve.get("metrics", {}).items():
        for item in items:
            metric = item.get("cvssData", {})
            record["metrics"].append({"scheme": scheme, "score": metric.get("baseScore"), "vector": metric.get("vectorString"), "source": item.get("source")})
    for item in cve.get("weaknesses", []):
        record["weaknesses"].extend(d["value"] for d in item.get("description", []) if re.fullmatch(r"CWE-\d+", d.get("value", "")))
    def walk(node: dict[str, Any], depth: int = 0, context: list[dict[str, Any]] | None = None) -> None:
        if depth > 20:
            raise ValueError("NVD configuration depth limit")
        path = (context or []) + [{"operator": node.get("operator", "OR"), "negate": node.get("negate", False), "predicate_count": len(node.get("cpeMatch", [])) + len(node.get("nodes", [])) + len(node.get("children", []))}]
        for match in node.get("cpeMatch", []):
            raw = {**match, "configuration_context": path}
            record["affected"].append({"version_expression": json.dumps(raw, sort_keys=True), "version_scheme": "cpe-evidence", "raw": raw})
        for child in node.get("nodes", []) + node.get("children", []):
            walk(child, depth + 1, path)
    for node in cve.get("configurations", []):
        walk(node)
    return record

def osv(value: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for cve_id in [a for a in value.get("aliases", []) if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)]:
        yield {"id": cve_id, "status": "WITHDRAWN" if value.get("withdrawn") else "PUBLISHED", "source_record_id": value["id"], "description": value.get("details", value.get("summary")), "published_at": value.get("published"), "modified_at": value.get("modified"), "raw_record_hash": raw_hash(value), "aliases": [value["id"]] + value.get("aliases", []), "references": [r["url"] for r in value.get("references", [])], "affected": [{"ecosystem": a.get("package", {}).get("ecosystem"), "product": a.get("package", {}).get("name"), "version_expression": json.dumps(a.get("ranges", [])), "version_scheme": "ecosystem-specific-evidence", "raw": a} for a in value.get("affected", [])]}

def cwe_catalog_version(data: bytes) -> str:
    parser = iterparse(io.BytesIO(data), events=("start",), forbid_dtd=True, forbid_entities=True, forbid_external=True)
    _, root = next(parser)
    version = root.attrib.get("Version", "")
    if root.tag.rsplit("}", 1)[-1] != "Weakness_Catalog" or not re.fullmatch(r"\d+(?:\.\d+)+", version):
        raise ValueError("Missing authoritative CWE catalog version")
    return version

def cwe_xml(data: bytes, url: str, seconds: int = 30, limit: int = 100, selected_ids: set[str] | None = None) -> Iterator[dict[str, Any]]:
    if len(data) > 134217728:
        raise ValueError("CWE XML size limit")
    start = time.monotonic()
    count = 0
    for event, element in iterparse(io.BytesIO(data), events=("end",), forbid_dtd=True, forbid_entities=True, forbid_external=True):
        if time.monotonic() - start > seconds:
            raise ValueError("CWE parser time limit")
        if element.tag.rsplit("}", 1)[-1] == "Weakness":
            cwe_id = "CWE-" + element.attrib["ID"]
            if selected_ids is not None and cwe_id not in selected_ids:
                element.clear()
                continue
            # Deliberately omit demonstrative examples, attack patterns and code nodes.
            allowed = {"Description", "Extended_Description", "Potential_Mitigations"}
            text = " ".join(" ".join(child.itertext()) for child in element if child.tag.rsplit("}",1)[-1] in allowed)
            yield {"title": element.attrib.get("Name", cwe_id), "section": cwe_id, "source_url": url.rstrip("/") + "/" + element.attrib["ID"] + ".html", "text": text, "type": "weakness", "external_id": cwe_id}
            count += 1
            element.clear()
            if count >= limit:
                break

def stream_records(source: Path | Any, pointer: str) -> Iterator[dict[str, Any]]:
    """Large JSON never falls back to unbounded json.load."""
    try:
        import ijson
    except ImportError as exc:
        raise RuntimeError("ijson required for feed streaming; install project model extras") from exc
    try:
        if isinstance(source, Path):
            with source.open("rb") as stream:
                yield from ijson.items(stream, pointer, use_float=True)
            return
        with source as stream:
            yield from ijson.items(stream, pointer, use_float=True)
            if hasattr(stream, "verify_eof"):
                stream.verify_eof()
    except ijson.JSONError as exc:
        raise ValueError(f"Malformed JSON stream: {exc}") from exc


def _extract_year(record: dict[str, Any]) -> int | None:
    for key in ("published_at", "modified_at"):
        val = record.get(key)
        if isinstance(val, str) and len(val) >= 4 and val[:4].isdigit():
            return int(val[:4])
    cve_id = record.get("id", "")
    parts = cve_id.split("-")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return None


def _include_vuln(record: dict[str, Any], min_year: int | None, kev_ids: set[str] | None) -> bool:
    cid = record.get("id", "").upper()
    if kev_ids and cid in kev_ids:
        return True
    if min_year is None:
        return True
    year = _extract_year(record)
    return year is not None and year >= min_year


def _copy_bounded_member(stream: IO[bytes], target: IO[bytes], expected_size: int, remaining_limit: int) -> None:
    copied = 0
    while chunk := stream.read(65536):
        copied += len(chunk)
        if copied > remaining_limit or copied > expected_size:
            raise ResourceLimit("Nested archive member expansion limit")
        target.write(chunk)
    if copied != expected_size:
        raise ValueError("Archive member size mismatch")
    target.flush()
    target.seek(0)


def cve5_bulk_zip(
    data: bytes | Path | IO[bytes],
    *,
    min_year: int | None = None,
    kev_ids: set[str] | None = None,
    max_unpacked_bytes: int = 536870912,
    max_records: int = 1500000,
    max_member_bytes: int = 8388608,
    _nested_depth: int = 0,
) -> Iterator[dict[str, Any]]:
    """Safely stream CVE List V5 release or delta ZIP archives into normalized assertions."""
    emitted = 0
    if isinstance(data, bytes):
        stream_ctx: Any = contextlib.nullcontext(io.BytesIO(data))
    elif isinstance(data, Path):
        stream_ctx = data.open("rb")
    else:
        data.seek(0)
        stream_ctx = contextlib.nullcontext(data)

    with stream_ctx as archive_stream:
        with zipfile.ZipFile(archive_stream) as archive:
            entries = archive.infolist()
            outer_size = validate_zip_entries(entries, limit=max_unpacked_bytes, max_members=1000000)
            if sum(1 for item in entries if item.filename.lower().endswith(".zip")) > 1:
                raise ResourceLimit("Multiple nested CVE archives require a separately budgeted manifest")
            for member in entries:
                if member.is_dir():
                    continue
                name = member.filename
                if name.lower().endswith(".zip"):
                    if _nested_depth >= 1:
                        raise ResourceLimit("CVE nested archive depth ceiling")
                    remaining_budget = max_unpacked_bytes - outer_size
                    if remaining_budget <= 0:
                        raise ResourceLimit("CVE nested archive exhaustion limit")
                    with tempfile.TemporaryFile() as nested_spool:
                        with archive.open(member) as member_stream:
                            _copy_bounded_member(member_stream, nested_spool, member.file_size, max_unpacked_bytes)
                        yield from cve5_bulk_zip(
                            nested_spool,
                            min_year=min_year,
                            kev_ids=kev_ids,
                            max_unpacked_bytes=remaining_budget,
                            max_records=max_records,
                            max_member_bytes=max_member_bytes,
                            _nested_depth=_nested_depth + 1,
                        )
                    continue
                base = Path(name).name
                if not base.startswith("CVE-") or not base.endswith(".json"):
                    continue
                if member.file_size > max_member_bytes:
                    raise ResourceLimit("CVE JSON member exceeds byte ceiling; reviewed handling required")
                with archive.open(member) as member_stream:
                    member_bytes = read_bounded_member(member_stream, member.file_size, max_member_bytes)
                payload = json.loads(member_bytes)
                for rec in cve5(payload):
                    if not _include_vuln(rec, min_year, kev_ids):
                        continue
                    yield rec
                    emitted += 1
                    if emitted > max_records:
                        raise ResourceLimit("CVE record ceiling; partial baseline refused")


def nvd2_feed_stream(
    path: Path,
    *,
    min_year: int | None = None,
    kev_ids: set[str] | None = None,
    max_records: int = 1000000,
) -> Iterator[dict[str, Any]]:
    """Stream NVD CVE JSON 2.0 feed items with optional year/KEV filtering."""
    count = 0
    for item in stream_records(path, "vulnerabilities.item"):
        record = nvd2(item)
        if not _include_vuln(record, min_year, kev_ids):
            continue
        yield record
        count += 1
        if count > max_records:
            raise ResourceLimit("NVD record ceiling; partial feed refused")


def epss_csv(raw_bytes: bytes, *, max_unpacked_bytes: int = 134217728, limit: int = 500000) -> Iterator[dict[str, Any]]:
    """Parse FIRST EPSS CSV or gzipped CSV preserving comment metadata and score bounds."""
    if raw_bytes[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes)) as gz:
            data = gz.read(max_unpacked_bytes + 1)
        if len(data) > max_unpacked_bytes:
            raise ResourceLimit("EPSS uncompressed CSV limit exceeded")
    else:
        if len(raw_bytes) > max_unpacked_bytes:
            raise ResourceLimit("EPSS CSV limit exceeded")
        data = raw_bytes

    text = data.decode("utf-8-sig")
    lines = text.splitlines()
    model_version: str | None = None
    score_date: str | None = None
    body_start = 0
    for idx, line in enumerate(lines):
        if line.startswith("#"):
            m_ver = re.search(r"model_version:([^\s,]+)", line)
            m_date = re.search(r"score_date:([^\s,]+)", line)
            if m_ver:
                model_version = m_ver.group(1)
            if m_date:
                score_date = m_date.group(1)
            body_start = idx + 1
        else:
            break

    if not score_date:
        raise ValueError("EPSS CSV missing required score_date comment metadata")

    reader = csv.DictReader(lines[body_start:])
    count = 0
    for row in reader:
        cve_id = (row.get("cve") or "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            continue
        score = float(row["epss"])
        percentile = float(row["percentile"])
        if not (0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0):
            raise ValueError(f"EPSS values out of [0, 1] bounds for {cve_id}")
        yield {
            "cve_id": cve_id,
            "epss_score": score,
            "percentile": percentile,
            "score_date": score_date,
            "model_version": model_version,
        }
        count += 1
        if count > limit:
            raise ResourceLimit("EPSS record ceiling; partial feed refused")


def cpe_dictionary_xml(data: bytes | Path | Any, *, seconds: int = 30, limit: int = 3000000) -> Iterator[dict[str, Any]]:
    """Safely parse NVD CPE 2.3 dictionary XML without DTD or external entities."""
    if isinstance(data, bytes):
        if len(data) > 268435456:
            raise ResourceLimit("CPE dictionary XML size limit")
        stream_ctx: Any = contextlib.nullcontext(io.BytesIO(data))
    elif isinstance(data, Path):
        stream_ctx = data.open("rb")
    else:
        stream_ctx = data

    started = time.monotonic()
    count = 0
    with stream_ctx as stream:
        for _, elem in iterparse(
            stream, events=("end",), forbid_dtd=True, forbid_entities=True, forbid_external=True
        ):
            if time.monotonic() - started > seconds:
                raise ValueError("CPE XML parser time limit")
            tag = elem.tag.rsplit("}", 1)[-1]
            if tag == "cpe-item":
                title = None
                cpe23_uri = elem.attrib.get("name")
                cpe_name_id = None
                deprecated = elem.attrib.get("deprecated", "").lower() == "true"
                for child in elem:
                    ctag = child.tag.rsplit("}", 1)[-1]
                    if ctag == "title" and title is None:
                        title = (child.text or "").strip() or None
                    elif ctag == "cpe23-item":
                        cpe23_uri = child.attrib.get("name") or cpe23_uri
                        cpe_name_id = child.attrib.get("cpeNameId") or cpe_name_id
                if cpe23_uri:
                    count += 1
                    if count > limit:
                        elem.clear()
                        raise ResourceLimit("CPE dictionary item ceiling; partial feed refused")
                    yield {
                        "cpe_name_id": cpe_name_id or digest(cpe23_uri),
                        "cpe23_uri": cpe23_uri,
                        "title": title,
                        "deprecated": deprecated,
                    }
                elem.clear()
        if hasattr(stream, "verify_eof"):
            stream.verify_eof()


def cpe_match_stream(source: Path | Any, *, limit: int = 3000000) -> Iterator[dict[str, Any]]:
    """Stream NVD CPE Match Criteria 2.0 JSON via ijson without full-file loading."""
    count = 0
    for item in stream_records(source, "matchStrings.item"):
        ms = item.get("matchString", item)
        mid = ms.get("matchCriteriaId")
        criteria = ms.get("criteria")
        if not mid or not criteria:
            continue
        count += 1
        if count > limit:
            raise ResourceLimit("CPE match criteria ceiling; partial feed refused")
        yield {
            "match_criteria_id": mid,
            "criteria": criteria,
            "version_start_including": ms.get("versionStartIncluding"),
            "version_start_excluding": ms.get("versionStartExcluding"),
            "version_end_including": ms.get("versionEndIncluding"),
            "version_end_excluding": ms.get("versionEndExcluding"),
            "status": ms.get("status", "Active"),
        }


def advisory_from_osv(value: dict[str, Any], *, default_license: str | None = None) -> list[dict[str, Any]]:
    """Extract normalized package advisory rows from OSV or GHSA OSV-schema records."""
    advisory_id = str(value["id"]).strip()
    raw_aliases = [advisory_id] + [str(a).strip() for a in value.get("aliases", []) if str(a).strip()]
    seen_alias_keys: set[str] = set()
    aliases: list[str] = []
    for alias in raw_aliases:
        norm = alias.upper() if re.fullmatch(r"(?:CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9-]+|PYSEC-\d{4}-\d+)", alias, re.I) else alias
        if norm not in seen_alias_keys:
            seen_alias_keys.add(norm)
            aliases.append(norm)
    cves = sorted({a for a in aliases if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)})
    cve_id = cves[0] if cves else None
    summary = value.get("summary") or value.get("details")
    refs = list(dict.fromkeys(r["url"] for r in value.get("references", []) if isinstance(r, dict) and r.get("url")))
    rec_license = (
        value.get("database_specific", {}).get("license")
        or value.get("license")
        or default_license
        or "per-record-unspecified"
    )
    rows: list[dict[str, Any]] = []
    for aff in value.get("affected", []):
        pkg = aff.get("package", {})
        ranges = [dict(r) for r in aff.get("ranges", []) if isinstance(r, dict)]
        if aff.get("versions"):
            ranges.append(
                {
                    "type": "EXPLICIT_VERSIONS",
                    "versions": list(dict.fromkeys(str(v) for v in aff["versions"])),
                    "source_field": "affected[].versions",
                }
            )
        db_spec = aff.get("database_specific")
        if isinstance(db_spec, dict) and db_spec.get("last_known_affected_version_range") and not aff.get("ranges"):
            ranges.append(
                {
                    "type": "DATABASE_SPECIFIC_RANGE",
                    "range": str(db_spec["last_known_affected_version_range"]),
                    "source_field": "affected[].database_specific",
                }
            )
        fixed: list[str] = []
        for r in ranges:
            for ev in r.get("events", []):
                if "fixed" in ev:
                    fixed.append(str(ev["fixed"]))
        rows.append(
            {
                "advisory_id": advisory_id,
                "ecosystem": pkg.get("ecosystem") or "unknown",
                "package_name": pkg.get("name") or "unknown",
                "cve_id": cve_id,
                "aliases": aliases,
                "source_aliases": raw_aliases,
                "summary": summary,
                "affected_ranges": ranges,
                "fixed_versions": sorted(set(fixed)),
                "references": refs,
                "license": str(rec_license),
                "published_at": value.get("published"),
                "modified_at": value.get("modified"),
                "withdrawn_at": value.get("withdrawn"),
            }
        )
    if not rows:
        rows.append(
            {
                "advisory_id": advisory_id,
                "ecosystem": "unspecified",
                "package_name": "unspecified",
                "cve_id": cve_id,
                "aliases": aliases,
                "source_aliases": raw_aliases,
                "summary": summary,
                "affected_ranges": [],
                "fixed_versions": [],
                "references": refs,
                "license": str(rec_license),
                "published_at": value.get("published"),
                "modified_at": value.get("modified"),
                "withdrawn_at": value.get("withdrawn"),
            }
        )
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["ecosystem"], row["package_name"])
        if key not in merged:
            merged[key] = {**row, "affected_ranges": [], "fixed_versions": []}
        target = merged[key]
        for item in row["affected_ranges"]:
            if item not in target["affected_ranges"]:
                target["affected_ranges"].append(item)
        target["fixed_versions"] = sorted(set(target["fixed_versions"]) | set(row["fixed_versions"]))
    return list(merged.values())


_COMMUNITY_FORBIDDEN_KEYS = frozenset(
    {
        "payload",
        "payloads",
        "poc",
        "exploit",
        "exploit_code",
        "raw_request",
        "requests",
        "http",
        "tcp",
        "headless",
        "code",
        "script",
        "command",
        "commands",
        "template_path",
        "local_poc_path",
        "file",
    }
)


def capec_xml(
    data: bytes,
    url: str = "https://capec.mitre.org/data/definitions/",
    *,
    seconds: int = 30,
    limit: int = 2000,
) -> Iterator[dict[str, Any]]:
    """Safely parse MITRE CAPEC XML without DTD/entities, omitting attack execution flows/payloads."""
    if len(data) > 134217728:
        raise ValueError("CAPEC XML size limit")
    started = time.monotonic()
    count = 0
    for _, elem in iterparse(
        io.BytesIO(data), events=("end",), forbid_dtd=True, forbid_entities=True, forbid_external=True
    ):
        if time.monotonic() - started > seconds:
            raise ValueError("CAPEC parser time limit")
        if elem.tag.rsplit("}", 1)[-1] == "Attack_Pattern":
            if elem.attrib.get("Status") == "Deprecated":
                elem.clear()
                continue
            cid = elem.attrib.get("ID", "")
            capec_id = f"CAPEC-{cid}"
            parts: list[str] = []
            related_cwes: list[str] = []
            for child in elem:
                ctag = child.tag.rsplit("}", 1)[-1]
                # Deliberately omit Example_Instances, Execution_Flow, and Payload_Activation_Impact.
                if ctag in ("Description", "Extended_Description", "Mitigations", "Prerequisites", "Solutions_and_Mitigations"):
                    snippet = " ".join(" ".join(child.itertext()).split())
                    if snippet:
                        parts.append(snippet)
                elif ctag == "Related_Weaknesses":
                    for rw in child:
                        cwe_num = rw.attrib.get("CWE_ID")
                        if cwe_num and cwe_num.isdigit():
                            related_cwes.append(f"CWE-{cwe_num}")
            cleaned_text, reasons = clean(" ".join(parts)) if parts else (elem.attrib.get("Name", capec_id), [])
            yield {
                "title": elem.attrib.get("Name", capec_id),
                "section": capec_id,
                "section_path": f"CAPEC > {capec_id}",
                "source_url": url.rstrip("/") + "/" + cid + ".html",
                "text": cleaned_text or elem.attrib.get("Name", capec_id),
                "type": "attack_pattern",
                "external_id": capec_id,
                "related_cwes": sorted(set(related_cwes)),
                "trust_tier": "tier_1_authoritative",
                "vulnerability_category": "attack_pattern",
                "exclusions": reasons,
            }
            count += 1
            elem.clear()
            if count >= limit:
                break


def attack_stix(
    data: bytes,
    url: str = "https://attack.mitre.org/",
    *,
    limit: int = 10000,
) -> Iterator[dict[str, Any]]:
    """Parse MITRE ATT&CK STIX 2.1 bundle for defensive technique/mitigation docs and graph links."""
    bundle = json.loads(data)
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("Invalid STIX bundle")
    count = 0
    for obj in bundle["objects"]:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        otype = obj.get("type")
        if otype not in ("attack-pattern", "course-of-action", "x-mitre-tactic"):
            continue
        ext_refs = obj.get("external_references", [])
        mitre_ref = next(
            (r for r in ext_refs if r.get("source_name") == "mitre-attack" and r.get("external_id")),
            None,
        )
        if not mitre_ref:
            continue
        ext_id = str(mitre_ref["external_id"])
        capecs = sorted(
            {
                (r["external_id"] if str(r["external_id"]).upper().startswith("CAPEC-") else f"CAPEC-{r['external_id']}").upper()
                for r in ext_refs
                if r.get("source_name") == "capec" and r.get("external_id")
            }
        )
        desc = obj.get("description") or ""
        detect = obj.get("x_mitre_detection") or ""
        body, reasons = clean(f"{desc}\n{detect}".strip())
        if not body:
            continue
        yield {
            "title": obj.get("name", ext_id),
            "section": ext_id,
            "section_path": f"ATT&CK > {otype} > {ext_id}",
            "source_url": mitre_ref.get("url") or url,
            "text": body,
            "type": "mitigation" if otype == "course-of-action" else "attack_pattern",
            "external_id": ext_id,
            "related_capecs": capecs,
            "trust_tier": "tier_1_authoritative",
            "vulnerability_category": otype,
            "exclusions": reasons,
        }
        count += 1
        if count >= limit:
            break


def sanitize_community_reference(
    source_id: str,
    item: dict[str, Any],
    *,
    trust_tier: str = "tier_2_community",
) -> dict[str, Any]:
    """Normalize reviewed community reference metadata without retaining PoC payloads or local exploit paths."""
    if trust_tier not in ("tier_2_community", "tier_3_unverified"):
        raise ValueError("Community sources cannot be promoted to tier_1_authoritative")
    safe_item = {k: v for k, v in item.items() if k.lower() not in _COMMUNITY_FORBIDDEN_KEYS}
    raw_desc = str(safe_item.get("description") or safe_item.get("summary") or safe_item.get("text") or "")
    cleaned_desc, reasons = clean(raw_desc)
    ext_id = str(safe_item.get("external_id") or safe_item.get("id") or "").strip() or None
    cves = sorted({m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,}\b", json.dumps(safe_item, sort_keys=True), re.I)})
    cwes = sorted({m.upper() for m in re.findall(r"\bCWE-\d+\b", json.dumps(safe_item, sort_keys=True), re.I)})
    title = str(safe_item.get("title") or safe_item.get("name") or ext_id or f"{source_id} reference").strip()
    section = ext_id or str(safe_item.get("section") or title)
    src_url = str(safe_item.get("source_url") or f"https://example.invalid/{source_id}/{section}")
    summary_parts = [p for p in (title, cleaned_desc, f"References: {', '.join(cves + cwes)}" if (cves or cwes) else "") if p]
    return {
        "title": title,
        "section": section,
        "section_path": f"Community ({trust_tier}) > {source_id} > {section}",
        "source_url": src_url,
        "text": "\n".join(summary_parts),
        "type": "community_reference",
        "external_id": ext_id or (cves[0] if cves else None),
        "related_cves": cves,
        "related_cwes": cwes,
        "trust_tier": trust_tier,
        "vulnerability_category": safe_item.get("vulnerability_category") or safe_item.get("severity") or "community-metadata",
        "exclusions": sorted(set(reasons + ["community_poc_paths_and_code_stripped"])),
    }


def exploitdb_csv(data: bytes, *, limit: int = 50000) -> Iterator[dict[str, Any]]:
    """Extract Exploit-DB CSV metadata cleanly with zero executable file paths retained."""
    text = data.decode("utf-8", errors="replace")
    reader = csv.DictReader(text.splitlines())
    count = 0
    for row in reader:
        eid = (row.get("id") or "").strip()
        if not eid:
            continue
        codes = row.get("codes") or ""
        cves = re.findall(r"CVE-\d{4}-\d{4,}", codes.upper())
        yield sanitize_community_reference(
            "exploitdb",
            {
                "id": f"EDB-{eid}",
                "title": row.get("description") or f"Exploit-DB metadata {eid}",
                "description": (
                    f"Advisory metadata only for type={row.get('type', 'unknown')}, "
                    f"platform={row.get('platform', 'unknown')}, codes={codes}."
                ),
                "source_url": f"https://www.exploit-db.com/exploits/{eid}",
                "cves": cves,
                "vulnerability_category": row.get("type") or "metadata",
            },
            trust_tier="tier_2_community",
        )
        count += 1
        if count >= limit:
            break


def nuclei_metadata(raw_yaml: str, template_id: str, url: str) -> dict[str, Any]:
    """Extract classification and remediation context from a Nuclei YAML header without execution steps."""
    import yaml

    parsed = yaml.safe_load(raw_yaml) or {}
    if not isinstance(parsed, dict):
        raise ValueError("Invalid Nuclei template metadata")
    info = parsed.get("info") or {}
    classification = info.get("classification") or {}
    return sanitize_community_reference(
        "nuclei_templates",
        {
            "id": str(parsed.get("id") or template_id),
            "title": str(info.get("name") or template_id),
            "description": str(info.get("description") or info.get("remediation") or ""),
            "severity": info.get("severity"),
            "cve": classification.get("cve-id"),
            "cwe": classification.get("cwe-id"),
            "source_url": url,
        },
        trust_tier="tier_2_community",
    )
