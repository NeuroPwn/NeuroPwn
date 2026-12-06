"""Structured, conservative product version applicability evaluation.

Evaluates explicit NVD cpeMatch ranges, CVE List V5 affected version ranges,
and OSV/GHSA ecosystem ranges without falling back to naive string ordering.
Missing, wildcard, or unrecognized schemes explicitly remain ``unknown`` or
``potentially_affected`` and never assert target exposure.
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import Any
from packaging.version import Version, InvalidVersion
from .cpe import parse_cpe

_VALID_STATUSES = ("affected", "not_affected", "potentially_affected", "unknown")
_PEP440_SCHEMES = frozenset({"pep440", "pypi", "pip", "python"})
_SEMVER_SCHEMES = frozenset({"semver", "npm", "cargo", "crates.io", "golang", "go"})
_GENERIC_SCHEMES = frozenset({"", "numeric", "cpe-evidence"})
_UNSUPPORTED_SCHEMES = frozenset({"apk", "git", "calver", "custom", "unsupported", "unknown"})
_SUPPORTED_SCHEMES = _PEP440_SCHEMES | _SEMVER_SCHEMES | frozenset({"nuget", "numeric", "cpe-evidence", "ecosystem-specific-evidence"})

_PEP440_VERSION_RE = re.compile(
    r"^[vV]?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-._]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-._]?(?P<pre_n>\d*))?"
    r"(?:[-._]?(?P<post_l>post|rev|r)[-._]?(?P<post_n>\d*))?"
    r"(?:[-._]?(?P<dev_l>dev)[-._]?(?P<dev_n>\d*))?"
    r"(?:\+(?P<local>[A-Za-z0-9][A-Za-z0-9._-]*))?$"
)
_SEMVER_VERSION_RE = re.compile(
    r"^[vV]?(?P<release>\d+(?:\.\d+)*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_PRE_STAGE_MAP = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "rc": 2,
    "pre": 2,
    "preview": 2,
    "m": 2,
}
_GENERIC_PRE_HEAD_RE = re.compile(r"^(alpha|a|beta|b|rc|pre|m)(\d*)$", re.I)


def normalize_version_scheme(scheme: str | None = None, ecosystem: str | None = None) -> str:
    """Map scheme and ecosystem names to canonical comparator families."""
    s = (scheme or "").strip().lower()
    e = (ecosystem or "").strip().lower()
    family = {"rpm":"rpm", "deb":"deb", "dpkg":"deb", "debian":"deb", "ubuntu":"deb", "maven":"maven"}.get(s)
    if family:
        return family
    if s in _GENERIC_SCHEMES | {"ecosystem-specific-evidence"}:
        family = {"maven":"maven", "debian":"deb", "ubuntu":"deb", "rpm":"rpm", "redhat":"rpm", "rocky linux":"rpm", "almalinux":"rpm", "red hat":"rpm", "red hat enterprise linux":"rpm", "rhel":"rpm"}.get(e.split(":",1)[0])
        if family:
            return family
    if s in _UNSUPPORTED_SCHEMES:
        return "unsupported"
    if s == "nuget" or (s in _GENERIC_SCHEMES | {"ecosystem-specific-evidence"} and e == "nuget"):
        return "nuget"
    if s in _PEP440_SCHEMES:
        return "pep440"
    if s in _SEMVER_SCHEMES:
        return "semver"
    if s == "ecosystem-specific-evidence":
        if e in _PEP440_SCHEMES:
            return "pep440"
        if e in _SEMVER_SCHEMES:
            return "semver"
        return "unsupported"
    if s in _GENERIC_SCHEMES:
        if e in _PEP440_SCHEMES:
            return "pep440"
        if e in _SEMVER_SCHEMES:
            return "semver"
        return "unsupported" if e and e not in _PEP440_SCHEMES | _SEMVER_SCHEMES else "generic"
    return "unsupported"


def _semver_pre_key(pre: str) -> tuple[tuple[int, int | str], ...]:
    parts: list[tuple[int, int | str]] = []
    for tok in pre.split("."):
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            parts.append((1, tok))
    return tuple(parts)


def parse_version_tuple(
    raw: str | None,
    scheme: str | None = None,
    *,
    ecosystem: str | None = None,
) -> tuple[Any, ...] | None:
    """Parse a supported version into a comparable canonical key using ecosystem semantics.

    Returns ``None`` on wildcards (``*``, ``-``), range operators, vendor suffixes,
    or unsupported schemes so callers explicitly return ``unknown``.
    """
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if len(text) > 512 or not text.isascii():
        return None
    if not text or text in ("*", "-") or any(ch in text for ch in (" ", "<", ">", "=", "^", ",")):
        return None

    family = normalize_version_scheme(scheme, ecosystem)
    if family in {"maven", "deb", "rpm"}:
        try:
            from univers.versions import MavenVersion, DebianVersion, RpmVersion
            cls = {"maven": MavenVersion, "deb": DebianVersion, "rpm": RpmVersion}[family]
            if not re.fullmatch(r"[0-9][A-Za-z0-9.+:~_-]*", text) or not cls.is_valid(text):
                return None
            return (family, 0, (0,), (cls(text),))
        except (ValueError, TypeError, ImportError):
            return None
    if family == "unsupported":
        return None

    if family == "pep440":
        try:
            parsed=Version(text)
        except InvalidVersion:
            return None
        if parsed.local is not None:
            return None  # Vendor-local patches remain explicitly uncertain.
        pre=parsed.pre
        pre_key=(-1,) if pre is None and parsed.post is None and parsed.dev is not None else ((1,) if pre is None else (0,{"a":0,"b":1,"rc":2}[pre[0]],pre[1]))
        return ("pep440",parsed.epoch,parsed.release,pre_key,(0,) if parsed.post is None else (1,parsed.post),(1,) if parsed.dev is None else (0,parsed.dev))

    if family == "nuget":
        match=re.fullmatch(r"(?P<release>[0-9]+(?:\.[0-9]+){0,3})(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",text)
        if not match:return None
        release=tuple(int(x) for x in match.group("release").split("."))
        pre=match.group("pre")
        return ("nuget",0,release,(0,_semver_pre_key(pre.lower())) if pre else (1,()))

    if family == "semver":
        semver_text=text
        if (ecosystem or scheme or "").lower() in {"npm","cargo","crates.io","go","golang"} and semver_text.startswith("v"):
            semver_text=semver_text[1:]
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",semver_text):return None
        match = _SEMVER_VERSION_RE.fullmatch(semver_text)
        if not match:
            return None
        if any(len(part) > 1 and part.startswith("0") for part in match.group("release").split(".")):
            return None
        release = tuple(int(part) for part in match.group("release").split("."))
        pre = match.group("pre")
        if pre and any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in pre.split(".")):
            return None
        pre_sem = (0, _semver_pre_key(pre)) if pre else (1, ())
        # Per SemVer 2.0.0 Sec. 10, build metadata (+...) does not affect version precedence.
        return ("semver", 0, release, pre_sem)

    # Generic conservative mode: accepts standard dotted versions, SemVer dotted pre-releases
    # starting with standard tags (alpha/beta/rc/pre/m), PEP 440 .postN/.devN, and +build metadata.
    sem = _SEMVER_VERSION_RE.fullmatch(text)
    if sem:
        release = tuple(int(part) for part in sem.group("release").split("."))
        pre = sem.group("pre")
        if pre is None:
            return ("generic", 0, release, (1, ()), (0,), (1,))
        segs = pre.split(".")
        head = _GENERIC_PRE_HEAD_RE.fullmatch(segs[0])
        if head:
            stage = _PRE_STAGE_MAP[head.group(1).lower()]
            canonical_head = ("alpha", "beta", "rc")[stage]
            tail: list[tuple[int, int | str]] = [(1, canonical_head)]
            if head.group(2):
                tail.append((0, int(head.group(2))))
            for seg in segs[1:]:
                tail.append((0, int(seg)) if seg.isdigit() else (1, seg.lower()))
            return ("generic", 0, release, (0, tuple(tail)), (0,), (1,))
        if segs[0].lower() in ("post", "dev"):
            # Handle -postN / -devN through PEP 440 parser cleanly.
            pass
        else:
            # Vendor suffixes like "-ubuntu1", "-p3" remain unknown.
            return None

    pep = _PEP440_VERSION_RE.fullmatch(text)
    if not pep or pep.group("local") is not None:
        return None
    epoch = int(pep.group("epoch") or 0)
    release = tuple(int(part) for part in pep.group("release").split("."))
    pre_l = (pep.group("pre_l") or "").lower()
    pre_n = int(pep.group("pre_n") or 0) if pre_l else None
    post_l = pep.group("post_l")
    post_n = int(pep.group("post_n") or 0) if post_l else None
    dev_l = pep.group("dev_l")
    dev_n = int(pep.group("dev_n") or 0) if dev_l else None
    if not (pre_l or post_l or dev_l):
        return None
    if dev_n is not None and not pre_l and post_l is None:
        pre_k: tuple[Any, ...] = (-1, ())
        post_k: tuple[int, ...] = (0,)
        dev_k: tuple[int, ...] = (0, dev_n)
    else:
        if pre_l:
            canonical_head = ("alpha", "beta", "rc")[_PRE_STAGE_MAP[pre_l]]
            pre_k = (0, ((1, canonical_head), (0, pre_n or 0)))
        else:
            pre_k = (1, ())
        post_k = (1, post_n or 0) if post_l else (0,)
        dev_k = (0, dev_n or 0) if dev_l else (1,)
    return ("generic", epoch, release, pre_k, post_k, dev_k)


def _pad_release(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    max_len = max(len(a), len(b))
    return a + (0,) * (max_len - len(a)), b + (0,) * (max_len - len(b))


def compare_versions(
    a: str | None,
    b: str | None,
    *,
    scheme: str | None = None,
    ecosystem: str | None = None,
) -> int | None:
    """Compare two structured versions; returns -1, 0, 1 or None if non-comparable."""
    pa = parse_version_tuple(a, scheme=scheme, ecosystem=ecosystem)
    pb = parse_version_tuple(b, scheme=scheme, ecosystem=ecosystem)
    if pa is None or pb is None or pa[0] != pb[0]:
        return None
    if pa[1] != pb[1]:
        return -1 if pa[1] < pb[1] else 1
    ra, rb = _pad_release(pa[2], pb[2])
    if ra != rb:
        return -1 if ra < rb else 1
    ta, tb = pa[3:], pb[3:]
    if ta != tb:
        return -1 if ta < tb else 1
    return 0


def _in_bounds(
    target: str,
    *,
    start_inc: str | None = None,
    start_exc: str | None = None,
    end_inc: str | None = None,
    end_exc: str | None = None,
    scheme: str | None = None,
    ecosystem: str | None = None,
) -> str:
    """Evaluate structured version target against optional start/end bounds."""
    has_bound = any(x for x in (start_inc, start_exc, end_inc, end_exc))
    if not has_bound:
        return "unknown"
    if parse_version_tuple(target, scheme=scheme, ecosystem=ecosystem) is None:
        return "unknown"
    if start_inc is not None:
        cmp = compare_versions(target, start_inc, scheme=scheme, ecosystem=ecosystem)
        if cmp is None:
            return "unknown"
        if cmp < 0:
            return "not_affected"
    if start_exc is not None:
        cmp = compare_versions(target, start_exc, scheme=scheme, ecosystem=ecosystem)
        if cmp is None:
            return "unknown"
        if cmp <= 0:
            return "not_affected"
    if end_inc is not None:
        cmp = compare_versions(target, end_inc, scheme=scheme, ecosystem=ecosystem)
        if cmp is None:
            return "unknown"
        if cmp > 0:
            return "not_affected"
    if end_exc is not None:
        cmp = compare_versions(target, end_exc, scheme=scheme, ecosystem=ecosystem)
        if cmp is None:
            return "unknown"
        if cmp >= 0:
            return "not_affected"
    return "affected"


def evaluate_cpe_match(match: dict[str, Any], version: str) -> str:
    """Evaluate NVD cpeMatch evidence against a candidate product version."""
    if match.get('criteria'):
        try:
            identity = parse_cpe(match['criteria'])
            if any(identity[key].kind not in {'any','na'} for key in ('edition','sw_edition','target_sw','target_hw','other')):
                return 'unknown'  # target edition/update/environment not supplied by this API
        except (ValueError, KeyError):
            return 'unknown'

    if match.get("criteria"):
        try:
            named = parse_cpe(match["criteria"])
        except ValueError:
            return "unknown"
        update = named["update"]
        if update.kind in {"literal", "pattern"}:
            # Only a narrowly defined release/prerelease coordinate mapping is
            # supported. Arbitrary vendor update/edition labels stay unknown.
            qualifier = re.fullmatch(r"(alpha|a|beta|b|rc|pre|m)([0-9]+)", update.literal or "", re.I)
            target = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)-(alpha|a|beta|b|rc|pre|m)([0-9]+)", version, re.I)
            base = named["version"].literal
            # Different explicitly numeric releases cannot match a named
            # prerelease CPE, even when the caller supplied no update suffix.
            query_base=re.fullmatch(r'([0-9]+(?:\.[0-9]+)*)(?:-(?:alpha|a|beta|b|rc|pre|m)[0-9]+)?',version,re.I)
            if qualifier and query_base and base and re.fullmatch(r'[0-9]+(?:\.[0-9]+)*',base):
                release_order=compare_versions(query_base[1],base)
                if release_order is not None and release_order!=0:return 'not_affected'
            if not qualifier or not target or not base or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", base):
                return "unknown"
            same_base = compare_versions(target[1], base)
            if same_base is None:return "unknown"
            stage = lambda value: _PRE_STAGE_MAP[value.lower()]
            same_update = (stage(target[2]), int(target[3])) == (stage(qualifier[1]), int(qualifier[2]))
            if same_base != 0 or not same_update:return "not_affected"
            if any(match.get(k) for k in ("versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding")):
                return "unknown"  # update-qualified bounds need an explicit scheme
            return "affected" if match.get("vulnerable") is True else "unknown"
        if update.kind == "na" and re.search(r"[A-Za-z]", version):
            return "unknown"
    vulnerable = match.get("vulnerable")
    if vulnerable is False:
        return "not_affected"

    start_inc = match.get("versionStartIncluding") or match.get("version_start_including")
    start_exc = match.get("versionStartExcluding") or match.get("version_start_excluding")
    end_inc = match.get("versionEndIncluding") or match.get("version_end_including")
    end_exc = match.get("versionEndExcluding") or match.get("version_end_excluding")
    if any(x for x in (start_inc, start_exc, end_inc, end_exc)):
        verdict = _in_bounds(version, start_inc=start_inc, start_exc=start_exc, end_inc=end_inc, end_exc=end_exc)
        if verdict == "affected" and vulnerable is None:
            return "potentially_affected"
        return verdict

    try:
        cpe=parse_cpe(match.get("criteria", ""))
    except ValueError:
        return "unknown"
    component=cpe["version"]
    if component.kind in ("any","pattern"):
        return "potentially_affected" if vulnerable else "unknown"
    if component.kind=="na":return "unknown"
    cmp=compare_versions(version,component.literal)
    if cmp is None:return "unknown"
    return "affected" if cmp==0 else "not_affected"


def evaluate_cve5_versions(
    entries: list[dict[str, Any]],
    version: str,
    *,
    ecosystem: str | None = None,
    default_status: str | None = None,
) -> str:
    """Evaluate explicit ecosystem-aware CVE5 assertions, changes included; absence stays unknown."""
    if not entries:
        return "unknown"
    verdicts: list[str] = []
    all_bounded_supported = True
    for item in entries:
        raw_scheme = (item.get("versionType") or "").strip().lower()
        family = normalize_version_scheme(raw_scheme, ecosystem)
        if family == "unsupported" or parse_version_tuple(version, raw_scheme, ecosystem=ecosystem) is None:
            verdicts.append("unknown")
            all_bounded_supported = False
            continue
        start = item.get("version")
        if (raw_scheme == 'npm' or (ecosystem or '').casefold() == 'npm') and isinstance(start,str) and any(op in start for op in ('^','~','||','<','>','*',' - ')) and not (item.get('lessThan') or item.get('lessThanOrEqual')):
            all_bounded_supported = False  # outside a native range is not exhaustive safety evidence
            try:
                from semantic_version import NpmSpec, Version as NpmVersion
                member = NpmSpec(start).match(NpmVersion(version.removeprefix('v')))
            except (ImportError, ValueError, TypeError):
                verdicts.append('unknown')
                continue
            if member:
                verdicts.append('unknown' if item.get('changes') else {'affected':'affected','unaffected':'not_affected'}.get(item.get('status'),'unknown'))
            continue
        if family == 'maven' and isinstance(start,str) and start.startswith(('[','(')) and not item.get('lessThan') and not item.get('lessThanOrEqual'):
            try:
                from univers.maven import VersionRange, Version as MavenVersion
                native = VersionRange(start)
                member = MavenVersion(version) in native
            except (ImportError, ValueError, TypeError, AttributeError):
                verdicts.append('unknown')
                all_bounded_supported = False
                continue
            if member:
                verdicts.append({'affected':'affected','unaffected':'not_affected'}.get(item.get('status'),'unknown'))
            continue

        end = item.get("lessThan")
        end_inc = item.get("lessThanOrEqual")
        if start == "*" and not (end or end_inc):
            matches = True
        elif end or end_inc:
            if not raw_scheme and not ecosystem:
                verdicts.append("unknown")
                all_bounded_supported = False
                continue
            bound_verdict = _in_bounds(
                version,
                start_inc=None if start in (None, "0", "*") else str(start),
                end_exc=str(end) if end is not None else None,
                end_inc=str(end_inc) if end_inc is not None else None,
                scheme=raw_scheme,
                ecosystem=ecosystem,
            )
            if bound_verdict == "unknown":
                verdicts.append("unknown")
                all_bounded_supported = False
                continue
            matches = bound_verdict == "affected"
        else:
            all_bounded_supported = False
            cmp = compare_versions(version, str(start), scheme=raw_scheme, ecosystem=ecosystem)
            if cmp is None:
                verdicts.append("unknown")
                continue
            matches = cmp == 0
        if not matches:
            continue
        status = item.get("status", "unknown")
        changes = item.get("changes", [])
        # Choose the latest applicable change by structured comparison, regardless of input order.
        chosen = None
        for change in changes:
            cmp = compare_versions(version, change.get("at"), scheme=raw_scheme, ecosystem=ecosystem)
            if cmp is None:
                status = "unknown"
                break
            if cmp >= 0 and (
                chosen is None or compare_versions(change["at"], chosen["at"], scheme=raw_scheme, ecosystem=ecosystem) == 1
            ):
                chosen = change
        else:
            if chosen is not None:
                status = chosen.get("status", "unknown")
        verdicts.append({"affected": "affected", "unaffected": "not_affected"}.get(status, "unknown"))
    if "unknown" in verdicts or ("affected" in verdicts and "not_affected" in verdicts):
        return "unknown"
    if "affected" in verdicts:
        return "affected"
    if "not_affected" in verdicts:
        return "not_affected"
    if (default_status or "").lower() == "unaffected" and all_bounded_supported:
        return "not_affected"
    return "unknown"


def evaluate_osv_ranges(ranges: list[dict[str, Any]], version: str, *, ecosystem: str | None = None) -> str:
    """Union of release-coordinate ranges; commit coordinates remain separate."""
    if not ranges or not version or not isinstance(version, str):return "unknown"
    verdicts = []; complete_release = False; unresolved_release = False
    explicit_values = []; known_intervals = []
    for entry in ranges:
        kind = str(entry.get("type", "")).upper()
        if kind == "GIT":continue  # cannot interpret commits as a package release
        if kind == "EXPLICIT_VERSIONS":
            explicit_values.extend(entry.get("versions", []))
            if version in entry.get("versions", []):verdicts.append("affected")
            continue  # non-membership is not an exhaustive unaffected assertion
        scheme = "semver" if kind == "SEMVER" else normalize_version_scheme("ecosystem-specific-evidence", ecosystem) if kind == "ECOSYSTEM" else "unsupported"
        if scheme == "unsupported" or parse_version_tuple(version, scheme=scheme, ecosystem=ecosystem) is None:
            unresolved_release = True;continue
        events = entry.get("events", []);opened = False;introduced = None;valid = bool(events);intervals = [];definitions = []
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:valid = False;break
            if "introduced" in event:
                if opened:valid = False;break
                raw = str(event["introduced"])
                if raw not in {"0", "*"} and parse_version_tuple(raw, scheme=scheme, ecosystem=ecosystem) is None:valid = False;break
                introduced = None if raw in {"0", "*"} else raw;opened = True
            elif "fixed" in event or "last_affected" in event:
                if not opened:valid = False;break
                upper = str(event.get("fixed", event.get("last_affected")))
                if parse_version_tuple(upper, scheme=scheme, ecosystem=ecosystem) is None:valid = False;break
                if introduced is not None and compare_versions(introduced, upper, scheme=scheme, ecosystem=ecosystem) not in {-1,0}:valid = False;break
                intervals.append(_in_bounds(version, start_inc=introduced, end_exc=upper if "fixed" in event else None, end_inc=upper if "last_affected" in event else None, scheme=scheme, ecosystem=ecosystem))
                definitions.append((introduced, upper if 'fixed' in event else None, upper if 'last_affected' in event else None, scheme))
                opened = False;introduced = None
            else:valid = False;break
        if valid and opened:
            intervals.append("potentially_affected" if introduced is None or compare_versions(version,introduced,scheme=scheme,ecosystem=ecosystem) in {0,1} else "not_affected")
            definitions.append((introduced,None,None,scheme))
        if not valid or not intervals or "unknown" in intervals:unresolved_release = True;continue
        complete_release = True;verdicts.extend(intervals);known_intervals.extend(definitions)
    # A separate explicit-version branch outside these ranges demonstrates
    # incomplete release coverage; never turn its non-membership into safety.
    for listed in explicit_values:
        if not any(_in_bounds(str(listed),start_inc=lo,end_exc=hi,end_inc=last,scheme=family,ecosystem=ecosystem)=='affected' for lo,hi,last,family in known_intervals):
            unresolved_release = True
    if "affected" in verdicts:return "affected"
    if "potentially_affected" in verdicts:return "potentially_affected"
    if complete_release and not unresolved_release and verdicts and all(v == "not_affected" for v in verdicts):return "not_affected"
    return "unknown"


def evaluate_affected_entry(evidence: dict[str, Any], version: str | None) -> str:
    """Evaluate a stored ``affected`` row or dictionary against an explicit version string."""
    if not version:
        return "unknown"
    scheme = (evidence.get("version_scheme") or "").lower()
    ecosystem = evidence.get("ecosystem")
    if scheme in ("unsupported", "unknown", "") and not evidence.get("raw") and not evidence.get("raw_json"):
        return "unknown"
    if normalize_version_scheme(scheme, ecosystem) == "unsupported":
        return "unknown"

    raw = evidence.get("raw")
    if raw is None and evidence.get("raw_json"):
        try:
            raw = json.loads(evidence["raw_json"])
        except (TypeError, ValueError):
            return "unknown"
    if not isinstance(raw, dict):
        return "unknown"

    if "criteria" in raw or scheme == "cpe-evidence":
        verdict = evaluate_cpe_match(raw, version)
        context = raw.get("configuration_context")
        if context and any(c.get("negate") for c in context):
            return "unknown"  # neither a positive match nor its complement proves applicability
        # Legacy flattened rows have lost AND/NOT/environment context; do not certify them.
        conditional = context is None or any(c.get("negate") or (c.get("operator") == "AND" and c.get("predicate_count", 0) > 1) for c in context)
        if raw.get("vulnerable") is False:
            return "unknown"  # environmental predicate, not an unaffected-product assertion
        return "potentially_affected" if (conditional or raw.get("vulnerable") is not True) and verdict == "affected" else verdict
    if "versions" in raw and isinstance(raw["versions"], list):
        return evaluate_cve5_versions(
            raw["versions"],
            version,
            ecosystem=ecosystem or raw.get("ecosystem"),
            default_status=raw.get("defaultStatus"),
        )
    if "ranges" in raw and isinstance(raw["ranges"], list):
        pkg_eco = ecosystem or (raw.get("package", {}) or {}).get("ecosystem")
        return evaluate_osv_ranges(raw["ranges"], version, ecosystem=pkg_eco)
    if scheme in _SUPPORTED_SCHEMES and isinstance(evidence.get("version_expression"), str):
        try:
            expr = json.loads(evidence["version_expression"])
            if isinstance(expr, list) and expr and "introduced" not in expr[0]:
                if any("version" in x or "lessThan" in x for x in expr if isinstance(x, dict)):
                    return evaluate_cve5_versions(expr, version, ecosystem=ecosystem)
                if any("events" in x for x in expr if isinstance(x, dict)):
                    return evaluate_osv_ranges(expr, version, ecosystem=ecosystem)
        except ValueError:
            return "unknown"
    return "unknown"


def _extract_product_from_cpe(criteria: str) -> tuple[str | None, str | None]:
    try:
        cpe=parse_cpe(criteria)
        return cpe["vendor"].literal,cpe["product"].literal
    except ValueError:
        return None,None


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _resolve_graph_product_cves(
    db: sqlite3.Connection,
    needle: str,
    like: str,
    *,
    max_cves: int = 500,
) -> tuple[list[str], bool]:
    """Use indexed product/CVE graph nodes to avoid full scans of multi-million-row affected."""
    # If caller searched with a CPE URI, extract its vendor/product token for graph label lookup.
    lookup_like = like
    if needle.startswith("cpe:2.3:"):
        cpe_v, cpe_p = _extract_product_from_cpe(needle)
        token = cpe_p or cpe_v
        if token:
            lookup_like = f"%{_like_escape(token.lower())}%"

    product_nids = [
        r[0]
        for r in db.execute(
            "SELECT node_id FROM graph_nodes WHERE node_type='product' AND lower(label) LIKE ? ESCAPE '\\'",
            (lookup_like,),
        )
    ]
    if not product_nids:
        return [], False

    src_ids: list[str] = []
    seen_src: set[str] = set()
    edge_cap = max_cves + 100
    for start in range(0, len(product_nids), 400):
        batch_json = json.dumps(product_nids[start : start + 400])
        for rel in ("AFFECTS_PRODUCT", "REQUIRES_ENVIRONMENT"):
            for r in db.execute(
                "SELECT src_id FROM graph_edges "
                "WHERE dst_id IN (SELECT value FROM json_each(?)) AND relationship_type=?",
                (batch_json, rel),
            ):
                sid = r[0]
                if sid not in seen_src:
                    seen_src.add(sid)
                    src_ids.append(sid)
                    if len(src_ids) >= edge_cap:
                        break
            if len(src_ids) >= edge_cap:
                break
        if len(src_ids) >= edge_cap:
            break

    if not src_ids:
        return [], False

    cves: list[str] = []
    seen_cves: set[str] = set()
    for start in range(0, len(src_ids), 400):
        batch_json = json.dumps(src_ids[start : start + 400])
        for r in db.execute(
            "SELECT label FROM graph_nodes WHERE node_id IN (SELECT value FROM json_each(?)) AND node_type='cve'",
            (batch_json,),
        ):
            cid = r[0]
            if cid not in seen_cves:
                seen_cves.add(cid)
                cves.append(cid)
                if len(cves) >= max_cves:
                    break
        if len(cves) >= max_cves:
            break
    cves.sort()
    return cves, len(cves) >= max_cves or len(src_ids) >= edge_cap


def _identity_tokens(value: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", value.casefold())


def _product_identity_matches(query: str, fields: list[str]) -> bool:
    tokens = _identity_tokens(query)
    available = _identity_tokens(" ".join(fields))
    return bool(tokens) and all(any(t == word or (len(t) > 2 and (word.startswith(t) and word[len(t):].isdigit())) for word in available) for t in tokens)


def _product_strength(query: str, match: dict[str, Any]) -> int:
    normalized = "".join(_identity_tokens(query))
    names = [str(match.get("product") or ""), str(match.get("vendor") or "") + " " + str(match.get("product") or "")]
    return 2 if any(normalized == "".join(_identity_tokens(n)) for n in names) else 1


def query_product_evidence(
    db: sqlite3.Connection,
    product: str,
    *,
    version: str | None = None,
    cve_id: str | None = None,
    ecosystem: str | None = None,
    limit: int = 20,
    graph_db: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Retrieve structured applicability evidence from active snapshots without asserting exposure."""
    needle = product.strip().lower()
    if not needle or len(needle) > 256:
        raise ValueError("Valid product query (1..256 chars) required")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
        raise ValueError("limit must be an integer between 1 and 50")
    normalized_cve = cve_id.strip().upper() if cve_id else None
    if normalized_cve and not re.fullmatch(r"CVE-\d{4}-\d{4,}", normalized_cve):
        raise ValueError("Valid CVE identifier required (CVE-YYYY-NNNN)")

    # Broad prefilter only; all vendor/product tokens must subsequently be
    # corroborated by structured fields. Preserve package coordinates intact.
    search_needle = needle.split()[-1] if len(needle.split()) > 1 else needle
    escaped = _like_escape(search_needle)
    like = f"%{escaped}%"
    cpe_raw_like = like if needle.startswith("cpe:") else f"%cpe:2.3:%{escaped}%"
    eco_lower = ecosystem.strip().lower() if ecosystem else None

    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    gdb = graph_db if graph_db is not None else db
    graph_tables = tables if gdb is db else {r[0] for r in gdb.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    has_product_graph = (
        normalized_cve is None
        and "graph_nodes" in graph_tables
        and "graph_edges" in graph_tables
        and gdb.execute("SELECT 1 FROM graph_nodes WHERE node_type='product' LIMIT 1").fetchone() is not None
    )

    candidate_rows: list[sqlite3.Row] = []
    graph_truncated = False
    if has_product_graph:
        candidate_cves, graph_truncated = _resolve_graph_product_cves(gdb, search_needle, like, max_cves=500)
        for start in range(0, len(candidate_cves), 200):
            batch_json = json.dumps(candidate_cves[start : start + 200])
            params_g: list[Any] = [
                batch_json,
                like,
                like,
                cpe_raw_like,
                1 if eco_lower else 0,
                eco_lower or "",
                500 - len(candidate_rows),
            ]
            sql_g = (
                "SELECT a.ecosystem,a.vendor,a.product,a.version_expression,a.version_scheme,a.raw_json,"
                "ca.cve_id,ca.id assertion_id,ca.status assertion_status,s.source_id,s.id snapshot_id,s.revision "
                "FROM cve_assertions ca "
                "JOIN snapshots s ON s.id=ca.snapshot_id "
                "JOIN affected a ON a.assertion_id=ca.id "
                "WHERE ca.cve_id IN (SELECT value FROM json_each(?)) AND s.active=1 AND s.status='ready' "
                "AND (lower(coalesce(a.product,'')) LIKE ? ESCAPE '\\' "
                "OR lower(coalesce(a.vendor,'')) LIKE ? ESCAPE '\\' "
                "OR (a.product IS NULL AND lower(a.raw_json) LIKE ? ESCAPE '\\')) "
                "AND (?=0 OR lower(coalesce(a.ecosystem,''))=?) "
                "ORDER BY ca.cve_id, s.source_id LIMIT ?"
            )
            candidate_rows.extend(db.execute(sql_g, params_g).fetchall())
            if len(candidate_rows) >= 500:
                break
    else:
        params_d: list[Any] = [
            like,
            like,
            cpe_raw_like,
            1 if normalized_cve else 0,
            normalized_cve or "",
            1 if eco_lower else 0,
            eco_lower or "",
        ]
        order_suffix = " ORDER BY ca.cve_id, s.source_id LIMIT 500" if normalized_cve else " LIMIT 500"
        sql_base = (
            "SELECT a.ecosystem,a.vendor,a.product,a.version_expression,a.version_scheme,a.raw_json,"
            "ca.cve_id,ca.id assertion_id,ca.status assertion_status,s.source_id,s.id snapshot_id,s.revision "
            "FROM affected a JOIN cve_assertions ca ON ca.id=a.assertion_id JOIN snapshots s ON s.id=ca.snapshot_id "
            "WHERE s.active=1 AND s.status='ready' "
            "AND (lower(coalesce(a.product,'')) LIKE ? ESCAPE '\\' "
            "OR lower(coalesce(a.vendor,'')) LIKE ? ESCAPE '\\' "
            "OR (a.product IS NULL AND lower(a.raw_json) LIKE ? ESCAPE '\\')) "
            "AND (?=0 OR ca.cve_id=?) "
            "AND (?=0 OR lower(coalesce(a.ecosystem,''))=?)"
        )
        if normalized_cve:
            # Keep the exact identity predicate visible to the SQLite planner.
            # The optional (?=0 OR cve_id=?) form scans all affected rows even
            # when the caller supplied one CVE on this immutable 11 GiB store.
            scoped_sql = (
                "SELECT a.ecosystem,a.vendor,a.product,a.version_expression,a.version_scheme,a.raw_json,"
                "ca.cve_id,ca.id assertion_id,ca.status assertion_status,s.source_id,s.id snapshot_id,s.revision "
                "FROM cve_assertions ca JOIN affected a ON a.assertion_id=ca.id "
                "JOIN snapshots s ON s.id=ca.snapshot_id "
                "WHERE ca.cve_id=? AND s.active=1 AND s.status='ready' "
                "AND (lower(coalesce(a.product,'')) LIKE ? ESCAPE '\\' "
                "OR lower(coalesce(a.vendor,'')) LIKE ? ESCAPE '\\' "
                "OR (a.product IS NULL AND lower(a.raw_json) LIKE ? ESCAPE '\\')) "
                "AND (?=0 OR lower(coalesce(a.ecosystem,''))=?) "
                "ORDER BY ca.cve_id,s.source_id,ca.id,a.rowid LIMIT 500"
            )
            candidate_rows = db.execute(scoped_sql, [normalized_cve, like, like, cpe_raw_like, 1 if eco_lower else 0, eco_lower or ""]).fetchall()
        else:
            candidate_rows = db.execute(sql_base + order_suffix, params_d).fetchall()

    from ..retrieval.diagnostics import record as record_trace, enabled as trace_enabled
    if trace_enabled():
        record_trace({'route':'legacy_product','product':product,'version':version,'expression':{'product_like':like,'vendor_like':like,'graph_prefilter':has_product_graph},'lexical_candidates':sorted({r['cve_id'] for r in candidate_rows}),'post_500_cap':sorted({r['cve_id'] for r in candidate_rows}),'candidate_rows':len(candidate_rows)})
    matches: list[dict[str, Any]] = []
    candidates_checked = len(candidate_rows)
    selected_assertion_ids: list[str] = []
    for row in candidate_rows:
        raw_obj = json.loads(row["raw_json"])
        prod_name = (row["product"] or "").lower()
        vendor_name = (row["vendor"] or "").lower()
        criteria = (raw_obj.get("criteria") or "").lower()
        cpe_vendor, cpe_product = _extract_product_from_cpe(criteria)
        hay_parts = [prod_name, vendor_name, cpe_product or "", cpe_vendor or ""]
        if needle.startswith("cpe:"):
            hay_parts.append(criteria)
        haystack = " ".join(x for x in hay_parts if x)
        if not _product_identity_matches(needle, hay_parts) and not (needle.startswith("cpe:") and needle in haystack):
            continue
        row_dict = dict(row)
        row_dict["raw"] = raw_obj
        status = evaluate_affected_entry(row_dict, version) if version and row["assertion_status"] != "REJECTED" else "unknown"
        selected_assertion_ids.append(row["assertion_id"])
        matches.append(
            {
                "record_type": "cve_affected",
                "cve_id": row["cve_id"],
                "source_id": row["source_id"],
                "snapshot_id": row["snapshot_id"],
                "revision": row["revision"],
                "ecosystem": row["ecosystem"],
                "vendor": row["vendor"] or cpe_vendor,
                "product": row["product"] or cpe_product,
                "version_queried": version,
                "applicability": status,
                "version_scheme": row["version_scheme"],
                "conditions": raw_obj,
                "_assertion_id": row["assertion_id"],
                "references": [],
                "assertion_status": row["assertion_status"],
            }
        )

    if selected_assertion_ids:
        unique_aids = list(dict.fromkeys(selected_assertion_ids))
        refs_by_aid: dict[str, list[str]] = {aid: [] for aid in unique_aids}
        for start in range(0, len(unique_aids), 200):
            batch_json = json.dumps(unique_aids[start : start + 200])
            for r in db.execute(
                'SELECT assertion_id, url FROM "references" WHERE assertion_id IN (SELECT value FROM json_each(?))',
                (batch_json,),
            ):
                bucket = refs_by_aid[r[0]]
                if len(bucket) < 5:
                    bucket.append(r[1])
        for m in matches:
            aid = m.pop("_assertion_id")
            m['assertion_id'] = aid
            m["references"] = refs_by_aid.get(aid, [])
    else:
        for m in matches:
            m.pop("_assertion_id", None)


    # 2. Inspect structured advisories table if present (schema v2).
    if "advisories" in tables:
        adv_sql = (
            "SELECT adv.*, s.revision FROM advisories adv JOIN snapshots s ON s.id=adv.snapshot_id "
            "WHERE s.active=1 AND s.status='ready' AND lower(coalesce(adv.package_name,'')) LIKE ?"
        )
        adv_sql = adv_sql.replace("LIKE ?", "LIKE ? ESCAPE '\\'")
        adv_params: list[Any] = [like]
        if normalized_cve:
            adv_sql += " AND (adv.cve_id=? OR EXISTS (SELECT 1 FROM aliases al WHERE al.source_id=adv.source_id AND al.external_id=adv.advisory_id AND al.cve_id=?))"
            adv_params.extend([normalized_cve, normalized_cve])
        if ecosystem:
            adv_sql += " AND lower(coalesce(adv.ecosystem,''))=?"
            adv_params.append(ecosystem.strip().lower())
        adv_sql += " ORDER BY adv.advisory_id, adv.ecosystem, adv.package_name LIMIT ?"
        adv_params.append(max(0, 500 - candidates_checked))  # combined interpretation population stays bounded
        for adv in db.execute(adv_sql, adv_params):
            if not _product_identity_matches(needle, [adv["package_name"] or ""]):continue
            ranges = json.loads(adv["affected_ranges_json"])
            status = (
                evaluate_osv_ranges(ranges, version, ecosystem=adv["ecosystem"])
                if version and not adv["withdrawn_at"]
                else "unknown"
            )
            cve_aliases = [
                r[0]
                for r in db.execute(
                    "SELECT cve_id FROM aliases WHERE source_id=? AND external_id=? ORDER BY cve_id",
                    (adv["source_id"], adv["advisory_id"]),
                )
            ]
            matches.append(
                {
                    "record_type": "package_advisory",
                    "advisory_id": adv["advisory_id"],
                    "cve_id": adv["cve_id"],
                    "cve_aliases": cve_aliases,
                    "source_id": adv["source_id"],
                    "snapshot_id": adv["snapshot_id"],
                    "revision": adv["revision"],
                    "ecosystem": adv["ecosystem"],
                    "vendor": None,
                    "product": adv["package_name"],
                    "version_queried": version,
                    "applicability": status,
                    "version_scheme": "ecosystem-specific-evidence",
                    "withdrawn_at": adv["withdrawn_at"],
                    "conditions": {
                        "ranges": ranges,
                        "fixed_versions": json.loads(adv["fixed_versions_json"]),
                    },
                    "references": json.loads(adv["references_json"])[:5],
                    "license": adv["license"],
                }
            )

    if trace_enabled():
        record_trace({'route':'legacy_product','product':product,'version':version,'identity_matches':[{'cve_id':m.get('cve_id'),'strength':_product_strength(needle,m),'source_id':m['source_id']} for m in matches],'post_applicability':[{'cve_id':m.get('cve_id'),'state':m['applicability'],'source_id':m['source_id']} for m in matches]})
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in matches:
        key = item.get("cve_id") or item.get("advisory_id") or "unknown"
        groups.setdefault(key, []).append(item)
    quality = {"affected": 3, "potentially_affected": 2, "unknown": 1, "not_affected": 0}
    ordered = sorted(groups, key=lambda k: (-max(_product_strength(needle,m) for m in groups[k]), -max(quality[m["applicability"]] for m in groups[k]), k))
    for group in groups.values():group.sort(key=lambda m: (-_product_strength(needle,m), -quality[m["applicability"]], m["source_id"], m.get("snapshot_id", "")))
    selected = []
    for offset in range(max((len(v) for v in groups.values()),default=0)):
        for key in ordered:
            if offset < len(groups[key]) and len(selected) < limit:selected.append(groups[key][offset])
        if len(selected) >= limit:break
    output_truncated = len(selected) < len(matches)
    matches = selected
    if trace_enabled():
        record_trace({'route':'legacy_product','product':product,'version':version,'final':[{'cve_id':m.get('cve_id'),'strength':_product_strength(needle,m),'applicability':m['applicability'],'source_id':m['source_id']} for m in matches]})
    vendor_labels = {str(m.get('vendor')).casefold() for m in matches if m.get('vendor')}
    summary_counts = {k: sum(1 for m in matches if m["applicability"] == k) for k in _VALID_STATUSES}
    return {
        "product": product,
        "version": version,
        "cve_filter": normalized_cve,
        "ecosystem_filter": ecosystem,
        "match_count": len(matches),
        "candidate_limit": 500,
        "candidate_limit_reached": bool(candidates_checked == 500 or graph_truncated or output_truncated),
        "status_counts": summary_counts,
        "matches": matches,
        "exposure": "unknown",
        "limitations": [
            "Product candidates are prefiltered in SQLite and bounded to500 before interpretation; a truncated search is not proof of absence.",
            "A product banner, CVE identifier, KEV entry, KEV status or version range match is not proof of target vulnerability exposure.",
            "Unrecognized or missing version schemes explicitly remain 'unknown' rather than using lexicographic string sorting.",
        ] + (["Multiple vendor identities or source vendor labels remain in the bounded result; identity ambiguity must be resolved before drawing product conclusions."] if len(vendor_labels)>1 else []),
    }

