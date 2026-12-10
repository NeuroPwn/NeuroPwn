"""Hybrid, adaptive, weighted-RRF, and sufficiency-gated read-only retrieval."""
from __future__ import annotations

from ..validation import validate_query

from collections import Counter, OrderedDict
import copy
import json
import math
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from ..common import digest, utcnow
from ..normalize.text import (
    QUERY_STOPWORDS,
    extract_content_tokens,
    normalized_words,
    stem_variants,
)
from ..storage.database import advisory_lookup, connect, cve_lookup
from ..storage.payload import source_provenance
from .index import Index
from .scope import logical_document, scoped_ranking
from .literal import (without_controls, build_context, reference_context,
                      technical_specificity, anchor_in, anchored_partial, source_references)
from .reranker import Reranker
from .fts import ranked_candidates

_STOPWORDS = QUERY_STOPWORDS

_APPLICABILITY_TERMS = frozenset(
    {"affected", "unaffected", "vulnerable", "version", "versions", "cpe", "fixed", "patch", "patche", "upgraded"}
)

_EVIDENCE_STATES = frozenset(
    {"supported", "partial_evidence", "no_evidence", "unknown_identifier", "conflicting_evidence"}
)


@dataclass(frozen=True)
class Evidence:
    document_id: str
    chunk_id: str
    title: str
    source_url: str
    source_revision: str
    excerpt: str
    rank: int
    retrieval_method: str
    license: str
    content_hash: str
    snapshot_id: str
    section: str
    source_id: str
    rrf_score: float | None = None
    trust_tier: str = "tier_1_authoritative"
    rerank_score: float | None = None
    provenance: dict[str, Any] = field(default_factory=dict)


@dataclass
class QueryResponse:
    query_id: str
    status: str
    snapshot_id: str
    retrieved_at: str
    evidence: list[Evidence] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    vulnerability: dict[str, Any] | None = None
    exposure: str = "unknown"
    evidence_state: str = "no_evidence"
    routing: dict[str, Any] = field(default_factory=dict)
    sufficiency: dict[str, Any] = field(default_factory=dict)
    scope: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RetrievalConfig:
    """Configurable retrieval routing, weighted RRF, sufficiency gate, and optional reranking.

    Neural sufficiency thresholds were calibrated solely on the separate development
    dataset (`data/evaluation/dev-calibration.json`), never on the held-out benchmark.
    """

    lexical_weight: float = 0.40
    semantic_weight: float = 1.00
    keyword_mode_lexical_weight: float = 0.60
    rrf_constant: int = 60
    candidate_limit: int = 20
    enable_sufficiency_gate: bool = True
    neural_supported_cosine: float = 0.725
    neural_partial_cosine: float = 0.695
    neural_supported_overlap: float = 0.25
    neural_partial_overlap: float = 0.35
    short_query_max_tokens: int = 2
    short_query_min_cosine: float = 0.680
    fts_only_min_overlap: float = 0.40
    fixture_min_cosine: float = 0.10
    fixture_min_overlap: float = 0.20
    rerank: bool = False
    rerank_pool: int = 10
    reranker: Reranker | None = None
    # Phase10.1 research settings remain opt-in pending independent acceptance.
    align_evidence_gate: bool = False
    fusion_strategy: str = "chunk_rrf"
    metadata_rank_boost: float = 0.0
    filtered_grounding: bool = False
    trace_candidates: bool = False
    literal_grounding: bool = False
    lexical_profile: str = 'context'
    technical_discovery: bool = False

    def __post_init__(self) -> None:
        if self.fusion_strategy not in ("chunk_rrf", "document_rrf"):
            raise ValueError("Unknown fusion strategy")
        if self.lexical_profile not in {'context','specificity'}:
            raise ValueError('Unknown lexical profile')
        if not math.isfinite(self.metadata_rank_boost) or not 0 <= self.metadata_rank_boost <= .25:
            raise ValueError("metadata_rank_boost must be between0 and0.25")


_PROSE_PREFIXES = frozenset(
    {
        "what", "how", "why", "when", "which", "where", "does", "do", "should", "must",
        "can", "could", "would", "explain", "describe", "is", "are", "hi", "hello", "hey",
        "please", "kindly",
    }
)

_IDENTIFIER_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|CAPEC-\d+|(?:TA|T|M)\d{4}(?:\.\d{3})?|"
    r"GHSA-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}|PYSEC-\d{4}-\d+)\b"
)

_STANDARD_VERSION_RE = re.compile(
    r"\b(?:owasp(?:\s+asvs|\s+wstg|\s+masvs|\s+samm)?|asvs|wstg|masvs|samm|"
    r"tls|ssl|dtls|http/?[123]?|quic|oauth|oidc|openid|saml|jwt|cvss|"
    r"nist(?:\s+sp)?\s+800-\d+|sp\s+800-\d+|fips\s+\d+|rfc\s+\d+|iso(?:/iec)?\s+\d+|pci(?:\s+dss)?|"
    r"cwe|capec|cve|att&ck|mitre|chapter|section|requirement|control|v)"
    r"(?:[\s._-]+(?:v|ver|version|rev))?[\s._:-]*\d+(?:\.\d+)*(?:-[a-z0-9]+)?\b",
    re.IGNORECASE,
)

_CORPUS_BRAND_TOKENS = frozenset({"owasp", "asvs", "wstg", "mitre", "cwe", "capec", "cheat", "sheet", "nist"})
_SECTION_CODE_RE = re.compile(r"^v\d+(?:\.\d+)*$", re.IGNORECASE)


def content_tokens(text: str) -> list[str]:
    """Extract normalized domain/word content tokens excluding stopwords."""
    return extract_content_tokens(text)


def _identifier_kind(identifier: str) -> str:
    upper = identifier.upper()
    if upper.startswith("CVE-"):
        return "cve"
    if upper.startswith("CWE-"):
        return "cwe"
    if upper.startswith("CAPEC-"):
        return "capec"
    if upper.startswith(("GHSA-", "PYSEC-")):
        return "advisory"
    return "attack"


def classify_query(text: str) -> dict[str, Any]:
    """Deterministically classify query intent and extract exact identifiers/tokens."""
    identifiers = _IDENTIFIER_RE.findall(text.upper())
    unique_ids = list(dict.fromkeys(identifiers))
    tokens = content_tokens(text)
    lowered = set(re.findall(r"[a-z0-9_.-]+", text.lower()))
    stripped_standards = without_controls(_STANDARD_VERSION_RE.sub(" ", text))
    has_version_num = bool(re.search(r"\b\d+\.\d+(?:\.\d+)*\b", stripped_standards))
    explicit_exposure = bool(
        re.match(r"^\s*(?:is|are|was|were|does|do)\b.*\b(?:vulnerable|vulnerabilit(?:y|ies)|affected|unaffected|exposed)\b", text.lower())
    )
    is_applicability = bool(lowered & _APPLICABILITY_TERMS) or has_version_num
    is_version_exposure = bool(not unique_ids and (has_version_num or explicit_exposure))
    words = text.split()
    first_word = words[0].lower().rstrip("?:,.") if words else ""
    looks_like_prose = len(tokens) >= 4 and (first_word in _PROSE_PREFIXES or len(words) >= 6)

    if len(unique_ids) > 1:
        query_type = "multi_identifier"
    elif len(unique_ids) == 1:
        query_type = f"exact_{_identifier_kind(unique_ids[0])}"
    elif is_applicability:
        query_type = "product_applicability"
    elif not tokens:
        query_type = "malformed_or_empty"
    elif len(tokens) <= 3 or (not looks_like_prose and any(re.search(r"[A-Z]{2,}|[a-z][A-Z]|[0-9]", w) for w in words)):
        query_type = "keyword_focused"
    else:
        query_type = "semantic_prose"

    return {
        "query_type": query_type,
        "identifiers": unique_ids,
        "content_tokens": tokens,
        "is_applicability": is_applicability,
        "is_version_exposure": is_version_exposure,
    }


def fts_expression(text: str, extra_terms: list[str] | None = None) -> str:
    # User punctuation/operators never enter the FTS grammar.
    words = re.findall(r"\w+", text, flags=re.UNICODE)
    if extra_terms:
        words.extend(re.findall(r"\w+", " ".join(extra_terms), flags=re.UNICODE))
    words = words[:128]
    return " OR ".join('"' + word.replace('"', '""') + '"' for word in words)


def _wants_cve_discovery(text: str, classified: dict[str, Any], products: set[str]) -> bool:
    """Named-product symptoms retain discovery even in explanatory questions."""
    words = [a.strip('.').casefold() for a in re.findall(r"[\w@./:+-]+", text)]
    atoms = set(words)
    phrases = {' '.join(words[i:i+n]) for n in range(2, 5) for i in range(len(words)-n+1)}
    for atom in list(atoms):
        if atom.startswith('pkg:') and atom.rfind('@') > atom.rfind('/'):
            atoms.add(atom.rsplit('@', 1)[0])
    generic = QUERY_STOPWORDS | {'server','client','session','cookie','cookies','password','service','system','application','api','http','tls','oauth','authentication','buffer','heap','stack','memory','code','security','input','output','certificate','validation','parser','error','message'}
    known_product = bool(((atoms-generic) | phrases) & products)
    explicit = bool(re.search(r"\bcves?\b|\b(?:find|list|which|discover)\b.{0,45}\bvulnerabilit", text, re.I))
    symptoms = bool(re.search(r"\b(?:vulnerabilit(?:y|ies)|vulnerable|affected|flaws?|bugs?|overflow|corruption|race|crash|jndi|denial|unexpected|unsafe)\b", text, re.I))
    return explicit or (known_product and (symptoms or bool(classified.get('is_version_exposure'))))


def weighted_rrf(
    paths: list[list[str]],
    weights: list[float] | None = None,
    constant: int = 60,
) -> list[tuple[str, float]]:
    """Fuse ranked chunk ID lists with configurable weights: sum_i w_i / (constant + rank_i)."""
    active_weights = list(weights) if weights is not None else [1.0] * len(paths)
    if len(active_weights) != len(paths):
        raise ValueError("weights length must match paths length")
    scores: dict[str, float] = {}
    for path, weight in zip(paths, active_weights):
        if weight <= 0:
            continue
        for rank, item in enumerate(dict.fromkeys(path), 1):
            scores[item] = scores.get(item, 0.0) + float(weight) / (constant + rank)
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))


def rrf(paths: list[list[str]], constant: int = 60) -> list[tuple[str, float]]:
    """Unweighted Reciprocal Rank Fusion baseline (`w = 1.0` per path)."""
    return weighted_rrf(paths, weights=None, constant=constant)


def select_evidence_chunks(
    items: list[tuple[str, float | None, float | None]],
    rows: dict[str, dict[str, Any]],
    limit: int,
) -> list[tuple[str, float | None, float | None]]:
    """Shared bounded selection for returned citations and their gate window."""
    seen_hashes: set[tuple[Any, ...]] = set()
    seen_docs: set[tuple[Any,...]] = set()
    primary: list[tuple[str, float | None, float | None]] = []
    secondary: list[tuple[str, float | None, float | None]] = []
    for item in items:
        row = rows[item[0]]
        document_key = logical_document(row)
        hash_key = (document_key, row['text_hash'])
        if hash_key in seen_hashes:
            continue
        seen_hashes.add(hash_key)
        if document_key not in seen_docs and len(primary) < limit:
            seen_docs.add(document_key)
            primary.append(item)
        elif len(primary) + len(secondary) < limit:
            secondary.append(item)
    return (primary + secondary)[:limit]


def document_rrf(
    paths: list[list[str]], rows: dict[str, dict[str, Any]],
    weights: list[float], constant: int = 60,
) -> list[tuple[str, float]]:
    """Fuse per-document ranks; retain a real best-ranked chunk per document."""
    document_paths = [list(dict.fromkeys(rows[cid]['document_id'] for cid in path)) for path in paths]
    document_scores = dict(weighted_rrf(document_paths, weights, constant))
    chunks = weighted_rrf(paths, weights, constant)
    by_document: dict[str, list[str]] = {}
    for cid, _ in chunks:
        by_document.setdefault(rows[cid]['document_id'], []).append(cid)
    ordered = sorted(by_document, key=lambda doc: (-document_scores[doc], doc))
    primary = [(by_document[doc][0], document_scores[doc]) for doc in ordered]
    secondary = [(cid, document_scores[doc]) for doc in ordered for cid in by_document[doc][1:]]
    return primary + secondary


def metadata_coverage(tokens: list[str], row: dict[str, Any]) -> float:
    """Literal normalized metadata alignment, never a relevance probability."""
    if not tokens:
        return 0.0
    words = normalized_words(f"{row['title']} {row['section']} {row.get('external_id') or ''}")
    return sum(bool((stem_variants(token) | normalized_words(token)) & words) for token in tokens) / len(tokens)


def _cve_evidence_state(record: dict[str, Any]) -> tuple[str, list[str]]:
    """Classify structured CVE evidence into supported / partial_evidence / conflicting_evidence."""
    assertions = record.get("assertions", [])
    notes: list[str] = []
    if not assertions:
        notes.append("KEV/identity metadata present without detailed CVE/NVD assertions (partial_evidence).")
        return "partial_evidence", notes

    statuses = {a.get("status") for a in assertions if a.get("status")}
    assessments: dict[str, set[tuple[float, str | None]]] = {}
    for assertion in assertions:
        for metric in assertion.get("metrics", []):
            if metric.get("score") is None:
                continue
            vector = metric.get("vector")
            scheme = metric.get("scheme", "unknown")
            version = (vector.split("/", 1)[0] if vector and vector.startswith("CVSS:")
                       else "CVSS:2.0" if vector and vector.startswith("AV:") and "cvss" in scheme.lower()
                       else "scheme:" + scheme.lower())
            assessments.setdefault(version, set()).add((float(metric["score"]), vector))
    sources = {a.get("source_id") for a in assertions if a.get("source_id")}
    if len(statuses) > 1 or any(len(values) > 1 for values in assessments.values()):
        notes.append("Multiple or conflicting source statuses/CVSS metrics preserved separately (conflicting_evidence).")
        return "conflicting_evidence", notes
    if statuses & {"REJECTED", "WITHDRAWN"}:
        return "partial_evidence", ["The authoritative record is rejected/withdrawn; it is not active vulnerability evidence."]
    if len(sources) == 1 and record.get("status") == "UNKNOWN":
        return "partial_evidence", notes
    return "supported", notes


def _normalized_words(text: str) -> set[str]:
    return normalized_words(text)


def _is_damerau_dl_one(a: str, b: str) -> bool:
    """Return True if a and b differ by exactly one substitution, insertion, deletion, or adjacent swap."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or a == b:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]:
            return True
        return False
    short, long = (a, b) if la < lb else (b, a)
    i = j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def _passage_word_overlap_detailed(
    query_variants: list[set[str]],
    words: set[str] | frozenset[str],
    idf_weights: list[float] | None = None,
) -> tuple[float, float, int]:
    if not query_variants:
        return 0.0, 0.0, 0
    matched_count = 0
    matched_weight = 0.0
    total_weight = 0.0
    for idx, variants in enumerate(query_variants):
        w = idf_weights[idx] if idf_weights is not None else 1.0
        total_weight += w
        if variants & words:
            matched_count += 1
            matched_weight += w
    ov = matched_count / len(query_variants)
    idf_ov = (matched_weight / total_weight) if total_weight > 0 else ov
    return ov, idf_ov, matched_count


def _passage_word_overlap(
    query_variants: list[set[str]],
    words: set[str] | frozenset[str],
    idf_weights: list[float] | None = None,
) -> tuple[float, float]:
    ov, idf_ov, _ = _passage_word_overlap_detailed(query_variants, words, idf_weights)
    return ov, idf_ov


def _candidate_token_overlap(
    tokens: list[str],
    rows: dict[str, dict[str, Any]],
    candidate_ids: list[str],
    window: int = 5,
    chunk_words: dict[str, frozenset[str]] | None = None,
) -> float:
    if not tokens or not candidate_ids:
        return 0.0
    query_variants = [stem_variants(tok) | normalized_words(tok) for tok in tokens]
    best = 0.0
    for cid in candidate_ids[:window]:
        words = chunk_words.get(cid) if chunk_words is not None else None
        if words is None:
            row = rows.get(cid)
            if not row:
                continue
            words = normalized_words(f"{row['title']} {row['section']} {row['text']}")
        ov, _ = _passage_word_overlap(query_variants, words)
        if ov > best:
            best = ov
    return best


def _corpus_df_context(
    index: Index | None,
    rows: dict[str, dict[str, Any]],
) -> tuple[dict[str, frozenset[str]] | None, Counter[str], int]:
    idx_words = getattr(index, "chunk_words", None) if index is not None else None
    idx_df = getattr(index, "token_df", None) if index is not None else None
    idx_total = getattr(index, "total_chunks", 0) if index is not None else 0
    if idx_words and idx_df and idx_total > 0:
        return idx_words, idx_df, idx_total
    df: Counter[str] = Counter()
    words_map: dict[str, frozenset[str]] = {}
    for cid, row in rows.items():
        w = frozenset(normalized_words(f"{row['title']} {row['section']} {row['text']}"))
        words_map[cid] = w
        df.update(w)
    return words_map, df, max(1, len(rows))


class Retriever:
    def __init__(self, index: Index, config: RetrievalConfig | None = None) -> None:
        self.index = index
        self.config = config or (RetrievalConfig(candidate_limit=50, align_evidence_gate=True, literal_grounding=True, technical_discovery=True) if getattr(index,"manifest",{}).get("retrieval_quality") else RetrievalConfig())
        self._grounding_cache: OrderedDict[frozenset[str], tuple[Counter[str], int]] = OrderedDict()
        self._grounding_lock = threading.Lock()
        self._lexical_cache: OrderedDict[tuple[int, str], tuple[str, ...]] = OrderedDict()
        self._lexical_lock = threading.Lock()
        self._vocab_buckets: dict[tuple[str, int], list[str]] | None = None
        self._literal_metadata: dict[str, Any] | None = None

    def _literal_context(self) -> dict[str, Any]:
        if self._literal_metadata is None:
            with connect(self.index.stores.knowledge_db, True) as db:
                columns={r[1] for r in db.execute('PRAGMA table_info(sources)')}
                labels={r[0]:r[1] for r in db.execute('SELECT id,name FROM sources')} if 'name' in columns else {}
            self._literal_metadata=build_context(self.index.chunk_rows,labels)
            taxonomy=self.index.manifest.get('retrieval_quality',{}).get('taxonomy_projection')
            if taxonomy:
                path=(self.index.directory/taxonomy['file']).resolve()
                if path.parent!=self.index.directory.resolve():raise ValueError('Taxonomy path escapes generation')
                from ..common import file_digest
                if file_digest(path)!=taxonomy['sha256']:raise ValueError('Taxonomy projection fingerprint mismatch')
                payload=json.loads(path.read_text(encoding='utf-8'))
                if payload['generation']!=self.index.stores.generation:raise ValueError('Taxonomy generation mismatch')
                self._literal_metadata['authoritative_taxonomy']=payload
        return self._literal_metadata

    def _lexical_candidates(self, db: Any, sql: str, params: list[Any]) -> list[str]:
        """Bounded generation-local memoization of immutable FTS results only."""
        if not getattr(self.index, 'manifest', {}).get('retrieval_quality'):
            return [r[0] for r in db.execute(sql, params)]
        key = (id(self.index), digest(json.dumps([sql, params], sort_keys=True)))
        with self._lexical_lock:
            cached = self._lexical_cache.get(key)
            if cached is not None:
                self._lexical_cache.move_to_end(key)
                return list(cached)
        result = tuple(ranked_candidates(db,sql,params))
        with self._lexical_lock:
            self._lexical_cache[key] = result
            self._lexical_cache.move_to_end(key)
            while len(self._lexical_cache) > 128:
                self._lexical_cache.popitem(last=False)
        return list(result)

    def _spell_corrections(self, raw_text: str, tokens: list[str], rows: dict[str, dict[str, Any]]) -> dict[str, str]:
        """Resolve bounded Damerau-Levenshtein=1 typos against indexed vocabulary without matching acronyms/OOC terms."""
        words_df = getattr(self.index, "token_df", None)
        if not words_df or not tokens:
            return {}
        raw_upper_tokens = {w.strip(".,?!:;()[]\"'").lower() for w in raw_text.split() if w.strip(".,?!:;()[]\"'").isupper()}
        missing = [
            t
            for t in tokens
            if t.isalpha()
            and len(t) >= 6
            and t not in raw_upper_tokens
            and max((words_df[v] for v in stem_variants(t)), default=0) == 0
        ]
        if not missing:
            return {}
        if self._vocab_buckets is None:
            buckets: dict[tuple[str, int], list[str]] = {}
            for word, count in words_df.items():
                if count >= 2 and len(word) >= 5 and word.isalpha():
                    buckets.setdefault((word[:2], len(word)), []).append(word)
            self._vocab_buckets = buckets
        corrections: dict[str, str] = {}
        for tok in missing:
            best_cand = None
            best_df = 0
            prefix = tok[:2]
            tlen = len(tok)
            for clen in (tlen - 1, tlen, tlen + 1):
                for cand in self._vocab_buckets.get((prefix, clen), ()):
                    if words_df[cand] > best_df and _is_damerau_dl_one(tok, cand):
                        best_cand = cand
                        best_df = words_df[cand]
            if best_cand is not None:
                corrections[tok] = best_cand
        return corrections

    def _grounding_context(self, rows: dict[str, dict[str, Any]]) -> tuple[dict[str, frozenset[str]] | None, Counter[str], int]:
        words, df, total = _corpus_df_context(self.index, rows)
        if not self.config.filtered_grounding or words is None or len(rows) == total:
            return words, df, total
        key = frozenset(rows)
        with self._grounding_lock:
            cached = self._grounding_cache.get(key)
            if cached is None:
                scoped_df: Counter[str] = Counter()
                for cid in rows:
                    scoped_df.update(words[cid])
                cached = (scoped_df, max(1, len(rows)))
                self._grounding_cache[key] = cached
                if len(self._grounding_cache) > 16:
                    self._grounding_cache.popitem(last=False)
            self._grounding_cache.move_to_end(key)
        return words, cached[0], cached[1]

    def _assess_prose_sufficiency(
        self,
        *,
        effective_mode: str,
        fixture: bool,
        tokens: list[str],
        rows: dict[str, dict[str, Any]],
        ranked_ids: list[str],
        semantic_pairs: list[tuple[str, float]],
        lexical_ids: list[str],
        evidence_limit: int = 5,
        spell_corrections: dict[str, str] | None = None,
    ) -> tuple[str, str, dict[str, Any], str | None]:
        """Evaluate whether retrieved prose evidence meets calibrated sufficiency thresholds."""
        if not ranked_ids or not tokens:
            return (
                "no_evidence",
                "no_evidence",
                {
                    "reason": "no_matching_candidates" if not ranked_ids else "empty_content_tokens",
                    "top_semantic_score": semantic_pairs[0][1] if semantic_pairs else None,
                    "top_lexical_overlap": 0.0,
                    "fts_candidates": len(lexical_ids),
                    "distinct_sources": 0,
                },
                "No qualifying evidence candidates matched the query.",
            )

        if not fixture and self.config.align_evidence_gate:
            selection_rows = rows
            if any('text_hash' not in rows[cid] or 'document_id' not in rows[cid] for cid in ranked_ids):
                # Direct callers of this helper historically supply minimal
                # passage rows. Loaded production metadata already has both.
                selection_rows = {cid:{**rows[cid],'document_id':rows[cid].get('document_id',cid),'text_hash':rows[cid].get('text_hash',digest(rows[cid]['text']))} for cid in ranked_ids}
            considered = [cid for cid, _, _ in select_evidence_chunks([(cid, None, None) for cid in ranked_ids], selection_rows, evidence_limit)]
        else:
            considered = ranked_ids[: 20 if fixture else evidence_limit]
        chunk_words, token_df, total_chunks = self._grounding_context(rows)
        top_cos = semantic_pairs[0][1] if semantic_pairs else None
        corr_map = spell_corrections or {}
        effective_tokens = [corr_map.get(tok, tok) for tok in tokens]
        overlap = _candidate_token_overlap(effective_tokens, rows, considered, window=len(considered), chunk_words=chunk_words)
        distinct_sources = len({rows[cid]["source_id"] for cid in considered if cid in rows})
        query_variants = [
            stem_variants(tok) | normalized_words(tok) | (stem_variants(corr_map[tok]) | normalized_words(corr_map[tok]) if tok in corr_map else set())
            for tok in tokens
        ]
        idf_weights = [
            math.log((total_chunks + 1) / (max((token_df[v] for v in variants), default=0) + 1)) + 1.0
            for variants in query_variants
        ]
        raw_absent = [
            tok
            for tok in tokens
            if max((token_df[v] for v in stem_variants(tok)), default=0) == 0
        ]
        absent_tokens = [tok for tok in raw_absent if tok not in corr_map]
        absent_count = len(absent_tokens)
        absent_ratio = absent_count / max(1, len(tokens))
        section_mismatch = any(_SECTION_CODE_RE.fullmatch(tok) for tok in raw_absent)
        brand_topic_absent = bool(
            not fixture
            and absent_count >= 1
            and (set(tokens) & _CORPUS_BRAND_TOKENS)
            and any(len(t) >= 3 for t in absent_tokens)
        )
        has_brand_tokens = bool(set(tokens) & _CORPUS_BRAND_TOKENS)
        non_brand_indices = [i for i, t in enumerate(tokens) if t not in _CORPUS_BRAND_TOKENS and (len(t) >= 3 or _SECTION_CODE_RE.fullmatch(t))]
        # A recognized section identity outranks heuristic rarity. Incidental
        # words such as "guarantees" must not replace the requested scope.
        explicit_scope_indices = [i for i in non_brand_indices if _SECTION_CODE_RE.fullmatch(tokens[i])]
        scope_anchor_indices = explicit_scope_indices or non_brand_indices
        max_non_brand_idx = max(scope_anchor_indices, key=lambda idx: idf_weights[idx]) if has_brand_tokens and scope_anchor_indices else None
        scope_candidates = considered
        if max_non_brand_idx is not None:
            # A provider-specific request must ground its most distinguishing
            # topic in a supporting passage. Corpus-wide presence (including
            # incidental reference labels) cannot supply that passage's scope.
            scope_candidates = []
            for cid in considered:
                words = chunk_words.get(cid) if chunk_words is not None else None
                if words is None:
                    row = rows.get(cid)
                    words = normalized_words(f"{row['title']} {row['section']} {row['text']}") if row else set()
                if query_variants[max_non_brand_idx] & words:
                    scope_candidates.append(cid)
            overlap = _candidate_token_overlap(effective_tokens, rows, scope_candidates, window=len(scope_candidates), chunk_words=chunk_words)
        signals: dict[str, Any] = {
            "top_semantic_score": top_cos,
            "top_lexical_overlap": round(overlap, 4),
            "fts_candidates": len(lexical_ids),
            "query_content_tokens": len(tokens),
            "distinct_sources": distinct_sources,
            "absent_corpus_tokens": absent_tokens,
            "effective_mode": effective_mode,
            "gate_chunk_ids": considered,
            "grounding_scope": "eligible_chunks" if self.config.filtered_grounding else "whole_index",
            "required_topic_anchors": [tokens[max_non_brand_idx]] if max_non_brand_idx is not None else [],
            "topic_anchor_chunk_ids": scope_candidates if max_non_brand_idx is not None else [],
        }
        if corr_map:
            signals["spell_corrections"] = dict(corr_map)

        if not self.config.enable_sufficiency_gate:
            return ("ok", "supported", {**signals, "gate_enabled": False}, None)

        if fixture:
            # Lexical fixture vectors live on sparse count inner products rather than BGE cosines.
            passes_fts = len(lexical_ids) > 0 and overlap >= self.config.fixture_min_overlap
            passes_sem = top_cos is not None and top_cos >= self.config.fixture_min_cosine and overlap >= self.config.fixture_min_overlap
            if effective_mode == "fts":
                ok = passes_fts or overlap >= 0.5
            elif effective_mode == "semantic":
                ok = passes_sem or overlap >= 0.5
            else:
                ok = passes_fts or passes_sem or overlap >= 0.5
            if not ok:
                return (
                    "no_evidence",
                    "no_evidence",
                    {**signals, "reason": "fixture_insufficient_overlap"},
                    "Retrieved fixture candidates failed token overlap sufficiency threshold; abstaining.",
                )
            return ("ok", "supported", {**signals, "reason": "fixture_supported"}, None)

        if section_mismatch:
            return (
                "no_evidence",
                "no_evidence",
                {**signals, "reason": "ungrounded_section_identifier"},
                "Requested chapter or section identifier is not present in the local snapshot; abstaining.",
            )

        if max_non_brand_idx is not None and not scope_candidates:
            return (
                "no_evidence", "no_evidence",
                {**signals, "reason": "requested_topic_not_grounded"},
                "Candidate passages do not ground the distinguishing topic of the requested source/framework scope.",
            )

        # Neural BGE / FAISS sufficiency calibration
        if effective_mode == "fts":
            if len(tokens) <= self.config.short_query_max_tokens and overlap >= 1.0:
                return ("ok", "supported", {**signals, "reason": "fts_short_exact_overlap"}, None)
            if not brand_topic_absent and overlap >= self.config.fts_only_min_overlap and (absent_count <= 1 or overlap >= 0.5):
                return ("ok", "supported", {**signals, "reason": "fts_lexical_supported"}, None)
            if not brand_topic_absent and overlap >= 0.25 and len(lexical_ids) >= 3 and absent_ratio < 0.25:
                return (
                    "partial",
                    "partial_evidence",
                    {**signals, "reason": "fts_partial_lexical_overlap"},
                    "Partial lexical match only; semantic verification not enabled in FTS-only mode.",
                )
            return (
                "no_evidence",
                "no_evidence",
                {**signals, "reason": "fts_insufficient_overlap"},
                "Keyword search did not find sufficient term overlap in local corpus; abstaining.",
            )

        if top_cos is None:
            raise ValueError("Missing top semantic similarity score for neural sufficiency evaluation")
        # Sufficiency signals must describe the SAME passage. A high cosine on
        # one topic cannot borrow token overlap from an unrelated lexical hit.
        top_ranked = set(considered)
        paired: list[tuple[float, float, float, int]] = []
        paired_ids: list[str] = []
        for cid, score in semantic_pairs:
            if cid not in top_ranked:
                continue
            words = chunk_words.get(cid) if chunk_words is not None else None
            if words is None:
                row = rows.get(cid)
                words = normalized_words(f"{row['title']} {row['section']} {row['text']}") if row else set()
            ov, idf_ov, matched_cnt = _passage_word_overlap_detailed(query_variants, words, idf_weights)
            paired.append((score, ov, idf_ov, matched_cnt))
            paired_ids.append(cid)

        ungrounded_query = brand_topic_absent or absent_count >= 2 or (absent_count >= 1 and absent_ratio >= 0.25 and len(tokens) >= 4)
        supported_pairs: list[tuple[float, float, float]] = []
        partial_pairs: list[tuple[float, float, float]] = []
        for idx_p, (cos, ov, idf_ov, matched_cnt) in enumerate(paired):
            cid_p = paired_ids[idx_p]
            p_words = chunk_words.get(cid_p) if chunk_words is not None else None
            if p_words is None:
                p_row = rows.get(cid_p)
                p_words = normalized_words(f"{p_row['title']} {p_row['section']} {p_row['text']}") if p_row else set()
            if has_brand_tokens and non_brand_indices:
                nb_hits = sum(1 for nb_i in non_brand_indices if query_variants[nb_i] & p_words)
                if nb_hits == 0 or (max_non_brand_idx is not None and not (query_variants[max_non_brand_idx] & p_words)):
                    # Generic provider overlap or unrelated topic words cannot
                    # replace the distinguishing requested topic, even partially.
                    continue
            min_matches_ok = matched_cnt >= (2 if len(tokens) >= 3 else 1)
            if len(tokens) <= self.config.short_query_max_tokens and ov >= 1.0 and cos >= self.config.short_query_min_cosine:
                supported_pairs.append((cos, ov, idf_ov))
            elif brand_topic_absent:
                if cos >= 0.84 and ov >= 0.70 and idf_ov >= 0.70 and min_matches_ok:
                    supported_pairs.append((cos, ov, idf_ov))
            elif ungrounded_query:
                if cos >= 0.80 and idf_ov >= 0.45 and min_matches_ok:
                    supported_pairs.append((cos, ov, idf_ov))
            elif corr_map and cos >= 0.68 and ov >= 0.50 and idf_ov >= 0.40 and min_matches_ok:
                supported_pairs.append((cos, ov, idf_ov))
            elif (
                (min_matches_ok and cos >= self.config.neural_supported_cosine and ov >= self.config.neural_supported_overlap and idf_ov >= 0.30)
                or (min_matches_ok and absent_count == 0 and cos >= 0.78 and idf_ov >= 0.35 and ov >= 0.35)
            ):
                supported_pairs.append((cos, ov, idf_ov))
            elif (
                (min_matches_ok and absent_count <= 1 and self.config.neural_partial_cosine <= cos < self.config.neural_supported_cosine
                 and ov >= self.config.neural_partial_overlap and idf_ov >= 0.30)
                or (min_matches_ok and absent_count == 0 and cos >= 0.75 and idf_ov >= 0.25)
            ):
                partial_pairs.append((cos, ov, idf_ov))
            elif absent_count == 0 and min_matches_ok and matched_cnt >= 3 and cos >= self.config.neural_partial_cosine and ov >= self.config.neural_partial_overlap and idf_ov >= 0.25:
                partial_pairs.append((cos, ov, idf_ov))

        signals["paired_candidate_signals"] = [
            {"chunk_id": cid, "cosine": cos, "overlap": round(ov, 4), "idf_overlap": round(idf_ov, 4), "matched_tokens": mc}
            for cid, (cos, ov, idf_ov, mc) in zip(paired_ids, paired)
        ]
        if supported_pairs:
            best_cos, best_ov, best_idf = max(supported_pairs, key=lambda x: (x[0], x[2], x[1]))
            signals["top_idf_overlap"] = round(best_idf, 4)
            if best_ov < 0.5:
                return ("partial", "partial_evidence", {**signals, "reason": "grounded_incomplete_context"}, "Relevant passages provide partial context; requested specifics and answer completeness are not established.")
            return ("ok", "supported", {**signals, "reason": "neural_and_lexical_supported"}, None)
        if partial_pairs:
            best_cos, best_ov, best_idf = max(partial_pairs, key=lambda x: (x[0], x[2], x[1]))
            signals["top_idf_overlap"] = round(best_idf, 4)
            return (
                "partial",
                "partial_evidence",
                {**signals, "reason": "borderline_partial_evidence"},
                "Partial evidence only: semantic/lexical alignment is borderline; treat excerpts as incomplete context.",
            )
        return (
            "no_evidence",
            "no_evidence",
            {
                **signals,
                "reason": "ungrounded_corpus_terms" if ungrounded_query else "no_candidate_meets_joint_threshold",
            },
            "No single passage meets the calibrated semantic, lexical, and corpus-grounding sufficiency criteria.",
        )

    def _filter_cached_rows(
        self,
        source_ids: list[str] | None,
        types: list[str] | None,
        trust_tiers: list[str] | None,
        identifier: str | None,
    ) -> tuple[dict[str, dict[str, Any]], set[str] | frozenset[str]]:
        all_rows = self.index.chunk_rows
        if not source_ids and not types and not trust_tiers and not identifier:
            return all_rows, self.index._all_chunk_ids
        src_set = set(source_ids) if source_ids else None
        type_set = set(types) if types else None
        tier_set = set(trust_tiers) if trust_tiers else None
        target_id = identifier.upper() if identifier else None
        filtered = {
            cid: row
            for cid, row in all_rows.items()
            if (src_set is None or row["source_id"] in src_set)
            and (type_set is None or row["doc_type"] in type_set)
            and (tier_set is None or row["trust_tier"] in tier_set)
            and (target_id is None or (row.get("external_id") or "").upper() == target_id)
        }
        return filtered, set(filtered)

    def _build_evidence_items(
        self,
        items: list[tuple[str, float | None, float | None]],
        rows: dict[str, dict[str, Any]],
        method: str,
        top_k: int,
    ) -> list[Evidence]:
        """Select deduplicated top_k Evidence favoring distinct documents before extra chunks."""
        ordered = [(key,score,ce,rows[key]) for key,score,ce in select_evidence_chunks(items,rows,top_k)]
        return [
            Evidence(
                row["document_id"],
                key,
                row["title"],
                row["source_url"],
                row["revision"],
                row["text"],
                idx + 1,
                method,
                row["license"],
                row["text_hash"],
                row["snapshot_id"],
                row["section"],
                row["source_id"],
                rrf_score,
                row["trust_tier"],
                ce_score,
                copy.deepcopy(row.get("provenance", {})),
            )
            for idx, (key, rrf_score, ce_score, row) in enumerate(ordered)
        ]

    def _query_multi_identifier(
        self,
        *,
        text: str,
        identifiers: list[str],
        response: QueryResponse,
        source_ids: list[str] | None,
        types: list[str] | None,
        mode: str,
        top_k: int,
        trust_tiers: list[str] | None,
    ) -> QueryResponse:
        if len(identifiers) > 5:
            response.evidence_state = "unknown_identifier"
            response.routing["effective_mode"] = "abstain_multi_identifier"
            response.sufficiency = {"reason": "multiple_identifiers_exceed_bound", "identifiers": identifiers}
            response.limitations.append("At most 5 identifiers may be queried together; issue separate exact lookups.")
            return response

        per_id: dict[str, QueryResponse] = {}
        ev_queues: list[list[Evidence]] = []
        vulns: list[dict[str, Any]] = []
        statuses: dict[str, str] = {}
        domains: set[str] = set()
        for ident in identifiers:
            sub = self.query(
                ident,
                source_ids=source_ids,
                types=types,
                mode=mode,
                top_k=top_k,
                trust_tiers=trust_tiers,
                rerank=False,
                _allow_multi=False,
            )
            per_id[ident] = sub
            statuses[ident] = sub.evidence_state
            domains.add(str(sub.scope.get("evidence_domain") or "unresolved"))
            if sub.evidence:
                ev_queues.append(list(sub.evidence))
            if sub.vulnerability is not None:
                vulns.append(sub.vulnerability)
            for lim in sub.limitations:
                if lim not in response.limitations:
                    response.limitations.append(lim)

        # Interleave evidence chunks round-robin so every matched identifier appears within top_k.
        merged_ev: list[Evidence] = []
        seen_chunk_ids: set[str] = set()
        idx = 0
        while len(merged_ev) < top_k and any(idx < len(q) for q in ev_queues):
            for q in ev_queues:
                if idx < len(q):
                    item = q[idx]
                    if item.chunk_id not in seen_chunk_ids:
                        seen_chunk_ids.add(item.chunk_id)
                        merged_ev.append(
                            Evidence(
                                item.document_id,
                                item.chunk_id,
                                item.title,
                                item.source_url,
                                item.source_revision,
                                item.excerpt,
                                len(merged_ev) + 1,
                                "multi_identifier",
                                item.license,
                                item.content_hash,
                                item.snapshot_id,
                                item.section,
                                item.source_id,
                                item.rrf_score,
                                item.trust_tier,
                                item.rerank_score,
                                copy.deepcopy(item.provenance),
                            )
                        )
                        if len(merged_ev) >= top_k:
                            break
            idx += 1

        if len(vulns) == 1:
            response.vulnerability = vulns[0]
        elif len(vulns) > 1:
            primary = dict(vulns[0])
            primary["related_vulnerabilities"] = vulns[1:]
            response.vulnerability = primary

        found_ids = [i for i, sub in per_id.items() if sub.status != "no_evidence"]
        missing_ids = [i for i, sub in per_id.items() if sub.evidence_state == "unknown_identifier"]
        filtered_ids = [i for i, sub in per_id.items() if sub.status == "no_evidence" and sub.evidence_state == "no_evidence"]
        response.evidence = merged_ev
        response.routing["effective_mode"] = "multi_identifier"
        response.scope["evidence_domain"] = "mixed" if len(domains) > 1 else next(iter(domains), "unresolved")
        response.sufficiency = {
            "reason": "multi_identifier_lookup",
            "identifiers": identifiers,
            "identifier_states": statuses,
            "matched_identifiers": found_ids,
            "unknown_identifiers": missing_ids,
            "filtered_identifiers": filtered_ids,
        }
        if not found_ids:
            response.status = "no_evidence"
            response.evidence_state = "unknown_identifier" if missing_ids else "no_evidence"
            return response
        if missing_ids or filtered_ids:
            response.limitations.append(f"Partial multi-identifier match; absent or filtered locally: {', '.join(missing_ids + filtered_ids)}.")
        if any(s == "conflicting_evidence" for s in statuses.values()):
            response.status = "ok" if not missing_ids else "partial"
            response.evidence_state = "conflicting_evidence"
        elif missing_ids or filtered_ids or all(s == "partial_evidence" for s in statuses.values() if s != "unknown_identifier"):
            response.status = "partial" if missing_ids or filtered_ids else "ok"
            response.evidence_state = "partial_evidence"
        else:
            response.status = "ok"
            response.evidence_state = "supported"
        return response

    def query(self, text: str, *, source_ids: list[str] | None = None, types: list[str] | None = None,
              mode: str = "hybrid", top_k: int = 5, trust_tiers: list[str] | None = None,
              rerank: bool | None = None, _allow_multi: bool = True) -> QueryResponse:
        response = self._query(text,source_ids=source_ids,types=types,mode=mode,top_k=top_k,
                               trust_tiers=trust_tiers,rerank=rerank,_allow_multi=_allow_multi)
        # Explicit standards-plus-identifier questions have two evidence domains.
        # Preserve exact lookup results and retrieve the named prose component.
        from .literal import REFERENCE
        if self.config.literal_grounding and _allow_multi and REFERENCE.search(text) and _IDENTIFIER_RE.search(text):
            prose_text=_IDENTIFIER_RE.sub(' ',text)
            prose=self._query(prose_text,source_ids=source_ids,types=types,mode=mode,top_k=top_k,
                              trust_tiers=trust_tiers,rerank=rerank,_allow_multi=False)
            identifier_count=len(response.evidence)
            combined=[];seen=set()
            for i in range(max(len(response.evidence),len(prose.evidence))):
                for lane in (response.evidence,prose.evidence):
                    if i<len(lane) and lane[i].chunk_id not in seen:
                        seen.add(lane[i].chunk_id);combined.append(lane[i])
            response.evidence=combined[:top_k]
            if response.evidence:
                response.status='partial';response.evidence_state='partial_evidence'
                response.scope['evidence_domain']='mixed'
                response.sufficiency['component_retrieval']={'identifier_evidence':identifier_count,'prose_status':prose.status,'complete_joint_answer_established':False}
                response.limitations.append('Exact identifier and named-standard evidence are combined; complete coverage of their relationship is not established.')
        discovery = (response.vulnerability or {}).get('discovery',{})
        if discovery.get('candidates') and not response.evidence:
            response.sufficiency['knowledge_evidence_state'] = response.evidence_state
            response.status = 'partial'
            response.evidence_state = 'partial_evidence'
        return response

    def _query(
        self,
        text: str,
        source_ids: list[str] | None = None,
        types: list[str] | None = None,
        mode: str = "hybrid",
        top_k: int = 5,
        *,
        trust_tiers: list[str] | None = None,
        rerank: bool | None = None,
        _allow_multi: bool = True,
    ) -> QueryResponse:
        validate_query(text, mode=mode, top_k=top_k, source_ids=source_ids, types=types,
                       trust_tiers=trust_tiers, rerank=rerank)

        classified = classify_query(text)
        identifiers = classified["identifiers"]
        is_fixture = bool(self.index.encoder.metadata.get("fixture"))

        response = QueryResponse(
            uuid.uuid4().hex,
            "no_evidence",
            digest(str(self.index.manifest["snapshots"])),
            utcnow(),
            limitations=[
                "Retrieved evidence does not confirm exposure. Independent verification is required.",
                "RRF ranks are not probabilities.",
            ],
            evidence_state="no_evidence",
            routing={"requested_mode": mode, "query_type": classified["query_type"]},
            scope={
                "contract_version": "1.1", "retrieval_scope": "local_snapshot",
                "index_generation": self.index.directory.name,
                "available_snapshot_sources": sorted({s['source_id'] for s in self.index.manifest['snapshots']}),
                "requested_filters": {"source_ids": list(source_ids or []), "types": list(types or []), "trust_tiers": list(trust_tiers or [])},
                "requested_top_k": top_k, "external_research_performed": False,
                "evidence_domain": "unresolved",
            },
        )
        if is_fixture:
            response.limitations.append(
                "Synthetic fixture corpus and lexical hash vectors; not production semantic evidence."
            )

        discovery_path = getattr(self.index, 'discovery_path', None)
        wants_discovery = _wants_cve_discovery(text, classified, getattr(self.index,'discovery_products',set()))
        if self.config.technical_discovery and not wants_discovery:
            from .intent import discovery_intent
            wants_discovery = discovery_intent(text, getattr(self.index, 'discovery_products', set()))
        allowed_sources = set(source_ids or []) & {'cve','nvd'} if source_ids else None
        scope_allows_discovery = (not source_ids or bool(allowed_sources)) and (not types or bool(set(types)&{'cve','vulnerability','advisory'})) and (not trust_tiers or 'tier_1_authoritative' in trust_tiers)
        if discovery_path and not identifiers and wants_discovery and scope_allows_discovery:
            from .discovery import discover, resolve_candidates
            result = resolve_candidates(discover(discovery_path,text,self.index.manifest.get('discovery',{}).get('projection_generation',self.index.stores.generation),limit=min(100,max(top_k,top_k*3 if source_ids else top_k))),self.index.stores.structured_db)
            if allowed_sources:
                for candidate in result['candidates']:
                    candidate['source_assertions']=[a for a in candidate['source_assertions'] if a['source_id'] in allowed_sources]
                    allowed_handles={a['id'] for a in candidate['source_assertions']}
                    candidate['assertions']=[a for a in candidate['assertions'] if a['assertion_id'] in allowed_handles]
                result['candidates']=[c for c in result['candidates'] if c['source_assertions']]
                result['coverage']['bounded_source_filter']=True
                result['truncated']=True  # bounded post-filtering is never exhaustive
            result['candidates']=result['candidates'][:top_k]
            response.vulnerability = {'discovery':result}
            response.routing['discovery'] = 'explicit_cve_or_product_symptom_intent'
            response.scope['discovery_domain'] = 'structured_cve_discovery'
            response.limitations.append('CVE candidates are not exposure/applicability findings; missing or truncated local evidence does not mean no vulnerability.')
        elif discovery_path:
            response.routing['discovery_skipped'] = 'pure_knowledge_or_no_product_signal' if not wants_discovery else 'requested_scope_excludes_discovery'

        # 1. Bounded multi-identifier resolution (up to 5 IDs)
        if len(identifiers) > 1:
            explicit_comparison = bool(re.search(r"\b(?:vs|versus|and|compare|comparison|between)\b|[&,]", text, re.IGNORECASE))
            if not _allow_multi or not explicit_comparison:
                response.evidence_state = "unknown_identifier"
                response.routing["effective_mode"] = "abstain_multi_identifier"
                response.sufficiency = {"reason": "multiple_identifiers_require_separate_queries", "identifiers": identifiers}
                return response
            return self._query_multi_identifier(
                text=text,
                identifiers=identifiers,
                response=response,
                source_ids=source_ids,
                types=types,
                mode=mode,
                top_k=top_k,
                trust_tiers=trust_tiers,
            )

        # 2. Exact structured CVE or GHSA/PYSEC advisory lookup precedence
        if identifiers and identifiers[0].startswith("CVE-"):
            response.scope["evidence_domain"] = "structured_cve"
            response.routing["effective_mode"] = "exact_cve"
            exact_tier = "tier_3_unverified" if is_fixture else "tier_1_authoritative"
            with connect(self.index.stores.structured_db, True) as db:
                record = cve_lookup(db, identifiers[0])
            if record is not None:
                if trust_tiers and exact_tier not in trust_tiers:
                    response.evidence_state = "no_evidence"
                    response.sufficiency = {"reason": "cve_excluded_by_filters", "identifier": identifiers[0]}
                    response.limitations.append(f"{identifiers[0]} exists locally but was excluded by requested trust_tiers.")
                    return response
                matched_assertions = (
                    [a for a in record["assertions"] if a["source_id"] in source_ids]
                    if source_ids
                    else record["assertions"]
                )
                has_kev = bool(record["kev"]["records"]) and (not source_ids or "kev" in source_ids)
                has_extras = (bool(record.get("epss", {}).get("records")) and (not source_ids or "epss" in source_ids)) or any(
                    not source_ids or a["source_id"] in source_ids for a in record.get("advisories", [])
                )
                if not source_ids or matched_assertions or has_kev or has_extras:
                    if source_ids:
                        record["assertions"] = matched_assertions
                        if "kev" not in source_ids:
                            record["kev"] = {"status": "unknown", "records": []}
                        if "epss" not in source_ids:
                            record.pop("epss", None)
                        if "advisories" in record:
                            record["advisories"] = [a for a in record["advisories"] if a["source_id"] in source_ids]
                    state, state_notes = _cve_evidence_state(record)
                    response.vulnerability = record
                    response.status = "ok"
                    response.evidence_state = state
                    response.limitations.extend(record["limitations"])
                    response.limitations.extend(state_notes)
                    response.sufficiency = {
                        "reason": "exact_cve_match",
                        "assertions": len(record["assertions"]),
                        "kev_status": record["kev"]["status"],
                    }
                    return response
                response.evidence_state = "no_evidence"
                response.sufficiency = {"reason": "cve_excluded_by_filters", "identifier": identifiers[0]}
                response.limitations.append(f"{identifiers[0]} exists locally but matched no requested source_ids.")
                return response
            response.evidence_state = "unknown_identifier"
            response.sufficiency = {"reason": "unknown_cve", "identifier": identifiers[0]}
            response.limitations.append(f"No authoritative local evidence found for {identifiers[0]}.")
            return response

        if identifiers and identifiers[0].startswith(("GHSA-", "PYSEC-")):
            response.scope["evidence_domain"] = "structured_advisory"
            response.routing["effective_mode"] = "exact_advisory"
            exact_tier = "tier_3_unverified" if is_fixture else "tier_1_authoritative"
            with connect(self.index.stores.structured_db, True) as db:
                adv_record = advisory_lookup(db, identifiers[0])
            if adv_record is not None:
                if trust_tiers and exact_tier not in trust_tiers:
                    response.evidence_state = "no_evidence"
                    response.sufficiency = {"reason": "advisory_excluded_by_filters", "identifier": identifiers[0]}
                    return response
                if source_ids:
                    adv_record["assertions"] = [a for a in adv_record["assertions"] if a["source_id"] in source_ids]
                    adv_record["advisories"] = [a for a in adv_record["advisories"] if a["source_id"] in source_ids]
                    if "kev" not in source_ids:
                        adv_record["kev"] = {"status": "unknown", "records": []}
                    if "epss" not in source_ids:
                        adv_record.pop("epss", None)
                    if not adv_record["assertions"] and not adv_record["advisories"] and not adv_record["kev"]["records"]:
                        response.evidence_state = "no_evidence"
                        response.sufficiency = {"reason": "advisory_excluded_by_filters", "identifier": identifiers[0]}
                        return response
                state, state_notes = (
                    _cve_evidence_state(adv_record)
                    if adv_record["assertions"]
                    else ("partial_evidence", ["Advisory metadata present without full CVE/NVD assertions."])
                )
                response.vulnerability = adv_record
                response.status = "ok"
                response.evidence_state = state
                response.limitations.extend(adv_record["limitations"])
                response.limitations.extend(state_notes)
                response.sufficiency = {
                    "reason": "exact_advisory_match",
                    "advisories": len(adv_record["advisories"]),
                    "aliases": adv_record["aliases"],
                    "assertions": len(adv_record["assertions"]),
                }
                return response
            response.evidence_state = "unknown_identifier"
            response.sufficiency = {"reason": "unknown_advisory", "identifier": identifiers[0]}
            response.limitations.append(f"No authoritative local evidence found for {identifiers[0]}.")
            return response

        # 3. Version-specific software exposure inquiries require structured lookup or CVE ID
        if classified.get("is_version_exposure") and not is_fixture:
            response.routing["effective_mode"] = "abstain_unstructured_applicability"
            response.sufficiency = {"reason": "product_version_requires_structured_lookup"}
            response.limitations.append(
                "Product/version applicability requires structured product evidence (product_evidence) or an exact CVE identifier; prose guidance documents cannot confirm affected software versions."
            )
            return response

        # 4. Filter eligible chunk rows cleanly (preloaded per Index generation when available)
        has_cached_rows = bool(getattr(self.index, "chunk_rows", None))
        if has_cached_rows:
            rows, eligible_ids = self._filter_cached_rows(
                source_ids, types, trust_tiers, identifiers[0] if identifiers else None
            )
        else:
            with connect(self.index.stores.knowledge_db, True) as db:
                doc_cols = {r[1] for r in db.execute("PRAGMA table_info(documents)")}
                has_trust_col = "trust_tier" in doc_cols
                params_fallback: list[Any] = [
                    1 if source_ids else 0,
                    json.dumps(list(source_ids)) if source_ids else "[]",
                    1 if types else 0,
                    json.dumps(list(types)) if types else "[]",
                    1 if (trust_tiers and has_trust_col) else 0,
                    json.dumps(list(trust_tiers)) if (trust_tiers and has_trust_col) else "[]",
                    1 if identifiers else 0,
                    identifiers[0].upper() if identifiers else "",
                ]
                if has_trust_col:
                    fallback_sql = (
                        "SELECT c.id chunk_id,c.text,c.text_hash,d.id document_id,d.title,d.section,"
                        "d.source_url,d.license,d.trust_tier trust_tier,s.revision,s.id snapshot_id,s.source_id "
                        "FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id "
                        "WHERE s.active=1 AND s.status='ready' "
                        "AND (?=0 OR s.source_id IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR d.type IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR d.trust_tier IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR upper(d.external_id)=?)"
                    )
                else:
                    fallback_sql = (
                        "SELECT c.id chunk_id,c.text,c.text_hash,d.id document_id,d.title,d.section,"
                        "d.source_url,d.license,'tier_1_authoritative' trust_tier,s.revision,s.id snapshot_id,s.source_id "
                        "FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id "
                        "WHERE s.active=1 AND s.status='ready' "
                        "AND (?=0 OR s.source_id IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR d.type IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR 'tier_1_authoritative' IN (SELECT value FROM json_each(?))) "
                        "AND (?=0 OR upper(d.external_id)=?)"
                    )
                provenance_columns = "".join("d." + key + "," for key in ("relations_json", "document_version", "section_path", "vulnerability_category", "retrieved_at") if key in doc_cols)
                fallback_sql = fallback_sql.replace("s.revision,s.id snapshot_id", "d.type doc_type," + provenance_columns + "s.revision,s.id snapshot_id")
                rows = {r["chunk_id"]: dict(r) for r in db.execute(fallback_sql, params_fallback)}
                for row in rows.values():
                    row["provenance"] = source_provenance(row)
                    row.pop('relations_json', None)
                eligible_ids = set(rows)

        response.scope['evidence_domain'] = 'knowledge_chunks'
        response.scope['eligible_chunk_count'] = len(rows)
        response.scope['eligible_document_sources'] = sorted({r['source_id'] for r in rows.values()})
        if not rows:
            if identifiers:
                exists_unfiltered = False
                if has_cached_rows and (source_ids or types or trust_tiers):
                    unfiltered_rows, _ = self._filter_cached_rows(None, None, None, identifiers[0])
                    exists_unfiltered = bool(unfiltered_rows)
                if exists_unfiltered:
                    response.evidence_state = "no_evidence"
                    response.sufficiency = {"reason": "identifier_excluded_by_filters", "identifier": identifiers[0]}
                    response.limitations.append(f"{identifiers[0]} exists locally but matched no requested source/type/trust filter.")
                else:
                    response.evidence_state = "unknown_identifier"
                    response.sufficiency = {"reason": f"unknown_{_identifier_kind(identifiers[0])}", "identifier": identifiers[0]}
                    response.limitations.append(f"No authoritative local evidence found for {identifiers[0]}.")
            else:
                response.sufficiency = {"reason": "no_eligible_chunks_for_filters"}
            return response

        if identifiers:
            id_kind = _identifier_kind(identifiers[0])
            ranked: list[tuple[str, float | None]] = [(key, None) for key in sorted(rows)]
            method = "exact"
            response.routing["effective_mode"] = f"exact_{id_kind}"
            response.evidence_state = "supported"
            response.sufficiency = {"reason": f"exact_{id_kind}_match", "matched_chunks": len(ranked)}
            suff_status = "ok"
        else:
            literal_scope={'sources':set(),'anchors':[],'ignored_section_anchors':set(),'grounding_text':text}
            context=None
            if has_cached_rows and not is_fixture and (self.config.literal_grounding or self.config.lexical_profile=='specificity'):
                context=self._literal_context()
            if self.config.literal_grounding and context is not None:
                literal_scope=reference_context(text,context,{r['source_id'] for r in rows.values()})
                grounded_tokens=content_tokens(without_controls(literal_scope['grounding_text']))
                if grounded_tokens:classified['content_tokens']=grounded_tokens
            spell_map = self._spell_corrections(text, classified["content_tokens"], rows) if not is_fixture else {}
            if spell_map:
                response.routing["spell_corrections"] = dict(spell_map)
            expression = fts_expression(text, extra_terms=list(spell_map.values()) if spell_map else None)
            if not expression or not classified["content_tokens"]:
                response.sufficiency = {"reason": "empty_or_stopword_only_query"}
                return response

            # Decide routing weights cleanly without ignoring explicit mode
            if mode == "adaptive":
                if classified["query_type"] in ("keyword_focused", "product_applicability"):
                    eff_mode = "weighted_hybrid"
                    w_fts = self.config.keyword_mode_lexical_weight
                    w_sem = self.config.semantic_weight
                else:
                    eff_mode = "weighted_hybrid"
                    w_fts = self.config.lexical_weight
                    w_sem = self.config.semantic_weight
            elif mode == "weighted_hybrid":
                eff_mode = "weighted_hybrid"
                w_fts = self.config.lexical_weight
                w_sem = self.config.semantic_weight
            elif mode == "hybrid":
                eff_mode = "hybrid"
                w_fts = 1.0
                w_sem = 1.0
            else:
                eff_mode = mode
                w_fts = 1.0 if mode == "fts" else 0.0
                w_sem = 1.0 if mode == "semantic" else 0.0

            response.routing["effective_mode"] = eff_mode
            response.routing["weights"] = {"fts": w_fts, "semantic": w_sem}

            lexical: list[str] = []
            if eff_mode != "semantic":
                # Open SQLite read-only only when FTS5 matching is requested.
                with connect(self.index.stores.knowledge_db, True) as db:
                    if (has_cached_rows and eligible_ids == self.index._all_chunk_ids
                            and len(eligible_ids) == len(self.index.id_to_pos)):
                        # All persisted chunks are eligible. Omitting an IN-list
                        # is equivalent only under this complete-set guard.
                        fts_sql = (
                            "SELECT chunk_fts.chunk_id FROM chunk_fts WHERE chunk_fts MATCH ? "
                            "ORDER BY bm25(chunk_fts) ASC,chunk_fts.chunk_id LIMIT ?"
                        )
                        fts_params = [expression, self.config.candidate_limit]
                    elif has_cached_rows:
                        # Index loading pins immutable generation metadata. The
                        # same eligible IDs already enforce active/source/type/
                        # trust filters for semantic retrieval; reuse that set
                        # rather than joining those tables for every FTS hit.
                        # BM25, tie ordering and the candidate limit are unchanged.
                        fts_sql = (
                            "SELECT chunk_fts.chunk_id FROM chunk_fts "
                            "WHERE chunk_fts MATCH ? AND chunk_fts.chunk_id IN "
                            "(SELECT value FROM json_each(?)) "
                            "ORDER BY bm25(chunk_fts) ASC,chunk_fts.chunk_id LIMIT ?"
                        )
                        fts_params = [expression, json.dumps(list(eligible_ids)), self.config.candidate_limit]
                    else:
                        has_trust_col = "trust_tier" in {r[1] for r in db.execute("PRAGMA table_info(documents)")}
                        fts_params: list[Any] = [
                            expression,
                            1 if source_ids else 0,
                            json.dumps(list(source_ids)) if source_ids else "[]",
                            1 if types else 0,
                            json.dumps(list(types)) if types else "[]",
                            1 if (trust_tiers and has_trust_col) else 0,
                            json.dumps(list(trust_tiers)) if (trust_tiers and has_trust_col) else "[]",
                            self.config.candidate_limit,
                        ]
                        if has_trust_col:
                            fts_sql = (
                                "SELECT chunk_fts.chunk_id FROM chunk_fts "
                                "JOIN chunks c ON c.id=chunk_fts.chunk_id "
                                "JOIN documents d ON d.id=c.document_id "
                                "JOIN snapshots s ON s.id=d.snapshot_id "
                                "WHERE chunk_fts MATCH ? AND s.active=1 AND s.status='ready' "
                                "AND (?=0 OR s.source_id IN (SELECT value FROM json_each(?))) "
                                "AND (?=0 OR d.type IN (SELECT value FROM json_each(?))) "
                                "AND (?=0 OR d.trust_tier IN (SELECT value FROM json_each(?))) "
                                "ORDER BY bm25(chunk_fts) ASC,chunk_fts.chunk_id LIMIT ?"
                            )
                        else:
                            fts_sql = (
                                "SELECT chunk_fts.chunk_id FROM chunk_fts "
                                "JOIN chunks c ON c.id=chunk_fts.chunk_id "
                                "JOIN documents d ON d.id=c.document_id "
                                "JOIN snapshots s ON s.id=d.snapshot_id "
                                "WHERE chunk_fts MATCH ? AND s.active=1 AND s.status='ready' "
                                "AND (?=0 OR s.source_id IN (SELECT value FROM json_each(?))) "
                                "AND (?=0 OR d.type IN (SELECT value FROM json_each(?))) "
                                "AND (?=0 OR 'tier_1_authoritative' IN (SELECT value FROM json_each(?))) "
                                "ORDER BY bm25(chunk_fts) ASC,chunk_fts.chunk_id LIMIT ?"
                            )
                    fts_col_count = len(db.execute("PRAGMA table_info(chunk_fts)").fetchall()) or 3
                    if self.index.manifest.get('retrieval_quality'):
                        quoted = self.config.lexical_profile=='specificity' and context is not None and not technical_specificity(text,context)
                        if fts_col_count <= 3:
                            weights = '0,0,1' if quoted else '0,2,1'
                        else:
                            pad = ',0' * (fts_col_count - 4)
                            weights = ('0,0,1,0' + pad) if quoted else ('0,2,1,3' + pad)
                        fts_sql = fts_sql.replace('bm25(chunk_fts)', 'bm25(chunk_fts,'+weights+')')
                        response.routing['lexical_fields']='quoted_passage' if quoted else 'source_context'
                    lexical = self._lexical_candidates(db, fts_sql, fts_params)
                    if self.config.literal_grounding and literal_scope['anchors']:
                        anchor_ids=[]
                        allowed=[cid for cid in eligible_ids if not literal_scope['sources'] or rows[cid]['source_id'] in literal_scope['sources']]
                        anchor_weights = '0,0,1' + (',0' * max(0, fts_col_count - 3))
                        for anchor in literal_scope['anchors'][:4]:
                            expr='text : "'+' '.join(re.findall(r'\w+',anchor))+'"'
                            sql='SELECT chunk_id FROM chunk_fts WHERE chunk_fts MATCH ? AND chunk_id IN (SELECT value FROM json_each(?)) ORDER BY bm25(chunk_fts,'+anchor_weights+'),chunk_id LIMIT 12'
                            anchor_ids.extend(self._lexical_candidates(db,sql,[expr,json.dumps(allowed)]))
                        lexical=list(dict.fromkeys([*lexical,*anchor_ids]))
                        response.routing['literal_anchor_candidate_count']=len(set(anchor_ids))
                        for value in re.findall(r'\bv(\d+(?:\.\d+)+)\b',text,re.I):
                            if any(str(rows[cid].get('provenance',{}).get('document_version') or rows[cid].get('document_version') or '')==value and any(anchor_in(rows[cid]['text'],a,definition=True) for a in literal_scope['anchors']) for cid in anchor_ids):
                                literal_scope['ignored_section_anchors'].add('v'+value)

            sem_query = text if not spell_map else f"{text} {' '.join(spell_map.values())}"
            evidence_scores: dict[str,float] = {}
            semantic_pairs = (
                self.index.semantic_with_scores(sem_query, eligible_ids, self.config.candidate_limit, score_candidates=evidence_scores, candidate_ids=lexical)
                if eff_mode != "fts"
                else []
            )
            semantic_ids = [cid for cid, _ in semantic_pairs]

            if eff_mode == "hybrid":
                ranked = rrf([lexical, semantic_ids], constant=self.config.rrf_constant)
            elif eff_mode == "weighted_hybrid":
                ranked = weighted_rrf(
                    [lexical, semantic_ids],
                    weights=[w_fts, w_sem],
                    constant=self.config.rrf_constant,
                )
            else:
                ranked = [(key, None) for key in (lexical if eff_mode == "fts" else semantic_ids)]

            if eff_mode in ('hybrid', 'weighted_hybrid'):
                if self.config.fusion_strategy == 'document_rrf':
                    ranked = document_rrf([lexical, semantic_ids], rows, [w_fts, w_sem], self.config.rrf_constant)
                if self.config.metadata_rank_boost:
                    prior_rank = {cid:i for i,(cid,_) in enumerate(ranked)}
                    ranked = sorted([(cid, score * (1 + self.config.metadata_rank_boost * metadata_coverage(classified['content_tokens'], rows[cid])))
                                     for cid, score in ranked], key=lambda pair: (-pair[1], prior_rank[pair[0]]))
            response.routing['retrieval_configuration'] = {
                'fusion_strategy': self.config.fusion_strategy, 'metadata_rank_boost': self.config.metadata_rank_boost,
                'aligned_gate': self.config.align_evidence_gate, 'filtered_grounding': self.config.filtered_grounding,
            }
            if self.config.trace_candidates:
                response.routing['candidate_trace'] = {'fts_expression':expression,'bm25':lexical,'dense':semantic_pairs,'union':sorted(set(lexical)|set(semantic_ids)),'fusion':ranked,'after_document_chunk_dedup':[x[0] for x in select_evidence_chunks([(k,sc,None) for k,sc in ranked],rows,top_k)]}
            ranked, scoped_metadata = scoped_ranking(text, ranked, rows, ignored_anchors=literal_scope['ignored_section_anchors'])
            if self.config.literal_grounding and literal_scope['anchors']:
                def anchor_quality(item):
                    row=rows[item[0]]
                    if literal_scope['sources'] and row['source_id'] not in literal_scope['sources']:return (0,0)
                    return (sum(anchor_in(row['text'],a,definition=True) for a in literal_scope['anchors']),sum(anchor_in(row['text'],a) for a in literal_scope['anchors']))
                ranked=sorted(ranked,key=anchor_quality,reverse=True)
            if self.config.trace_candidates:
                response.routing['candidate_trace']['after_scope'] = ranked
            response.scope.update(scoped_metadata)
            # Lexical passages receive their own cosine using the SAME query
            # vector. They do not borrow another passage's semantic score or
            # change the 20-candidate semantic ranking/fusion population.
            scored_pairs = list(dict([*semantic_pairs,*evidence_scores.items()]).items())

            # Assess sufficiency before building final Evidence items
            suff_status, evidence_state, suff_signals, suff_note = self._assess_prose_sufficiency(
                effective_mode=eff_mode,
                fixture=is_fixture,
                tokens=classified["content_tokens"],
                rows=rows,
                ranked_ids=[cid for cid, _ in ranked],
                semantic_pairs=scored_pairs,
                lexical_ids=lexical,
                evidence_limit=top_k,
                spell_corrections=spell_map,
            )
            response.sufficiency = suff_signals
            response.evidence_state = evidence_state
            if self.config.literal_grounding and not is_fixture:
                anchors_found={a for a in literal_scope['anchors'] if any(anchor_in(rows[cid]['text'],a) and (not literal_scope['sources'] or rows[cid]['source_id'] in literal_scope['sources']) for cid,_ in ranked)}
                if literal_scope['anchors'] and not anchors_found:
                    suff_status,evidence_state='no_evidence','no_evidence'
                    response.sufficiency={**suff_signals,'reason':'unknown_literal_control_anchor','missing_control_anchors':literal_scope['anchors']}
                elif suff_status=='no_evidence':
                    ids,signals=anchored_partial(text,[cid for cid,_ in ranked],rows,dict(scored_pairs),literal_scope,self.config.neural_partial_cosine,self.config.neural_partial_overlap)
                    if ids:
                        selected=set(ids);ranked=[item for item in ranked if item[0] in selected]
                        suff_status,evidence_state='partial','partial_evidence'
                        response.sufficiency={**suff_signals,**signals,'reason':'literal_source_partial_evidence','original_gate_reason':suff_signals.get('reason')}
                        response.limitations.append('Literal source/control evidence supports part of this request; complete coverage and requested conclusions are not established.')
                if anchors_found and set(literal_scope['anchors'])-anchors_found:
                    suff_status,evidence_state='partial','partial_evidence'
                    response.sufficiency['missing_control_anchors']=sorted(set(literal_scope['anchors'])-anchors_found)
                response.evidence_state=evidence_state
            if suff_note:
                response.limitations.append(suff_note)

            if self.config.trace_candidates:
                response.routing['candidate_trace']['sufficiency']={'status':suff_status,'state':evidence_state,'signals':response.sufficiency}
                response.routing['candidate_trace']['after_literal_grounding']=[cid for cid,_ in ranked]
            if suff_status == "no_evidence":
                response.status = "no_evidence"
                response.evidence = []
                return response

            method = eff_mode + ("-fixture" if is_fixture else "")

            # Optional locally cached cross-encoder reranker (disabled by default)
            use_rerank = self.config.rerank if rerank is None else rerank
            if use_rerank and self.config.reranker is not None and ranked:
                pool_pairs = ranked[: max(top_k, self.config.rerank_pool)]
                passages = [f"{rows[cid]['title']}\n{rows[cid]['text']}" for cid, _ in pool_pairs]
                ce_scores = self.config.reranker.score(text, passages)
                rescored = sorted(
                    [(cid, base_score, ce) for (cid, base_score), ce in zip(pool_pairs, ce_scores)],
                    key=lambda item: (-item[2], item[0]),
                )
                ranked_with_ce = [(cid, base_score, ce) for cid, base_score, ce in rescored] + [
                    (cid, base_score, None) for cid, base_score in ranked[len(pool_pairs) :]
                ]
                response.routing["reranker"] = self.config.reranker.metadata.get("name", "enabled")
                response.evidence = self._build_evidence_items(ranked_with_ce, rows, method + "+rerank", top_k)
                if self.config.align_evidence_gate:
                    prior_status = suff_status
                    prior_state = response.evidence_state
                    prior_suff = dict(response.sufficiency)
                    suff_status, response.evidence_state, response.sufficiency, note = self._assess_prose_sufficiency(
                        effective_mode=eff_mode, fixture=is_fixture, tokens=classified['content_tokens'], rows=rows,
                        ranked_ids=[e.chunk_id for e in response.evidence], semantic_pairs=scored_pairs,
                        lexical_ids=lexical, evidence_limit=top_k, spell_corrections=spell_map)
                    if prior_status == 'partial' and suff_status == 'ok' and 'missing_control_anchors' in prior_suff:
                        suff_status = prior_status
                        response.evidence_state = prior_state
                        response.sufficiency['missing_control_anchors'] = prior_suff['missing_control_anchors']
                    if note:
                        response.limitations.append(note)
                    if suff_status == 'no_evidence':
                        response.evidence = []
                response.status = suff_status if response.evidence else "no_evidence"
                return response
            if use_rerank and self.config.reranker is None:
                response.routing["reranker"] = "unavailable_fallback"
                response.limitations.append("Optional reranker requested but not cached locally; fell back cleanly.")

        items = [(cid, score, None) for cid, score in ranked]
        response.evidence = self._build_evidence_items(items, rows, method, top_k)
        if self.config.literal_grounding and response.evidence and getattr(self.index,'chunk_rows',None):
            references=source_references([e.chunk_id for e in response.evidence],rows,self._literal_context())
            if references:
                response.routing['source_taxonomy_references']=[{**r,'source_evidence':asdict(self._build_evidence_items([(r['reference_chunk_id'],None,None)],rows,'source-reference',1)[0])} for r in references]
        if self.config.literal_grounding and response.evidence:
            taxonomy=self._literal_context().get('authoritative_taxonomy')
            if taxonomy:
                relationships=[];seen=set()
                for evidence in response.evidence:
                    if evidence.source_id!='cwe':continue
                    revision=str(evidence.provenance.get('immutable_source_revision') or getattr(evidence,'document_version',None) or '')
                    if revision!=taxonomy['version']:continue
                    for ident in re.findall(r'\bCWE-\d+\b',evidence.section+' '+evidence.title):
                        for edge in taxonomy['weaknesses'].get(ident,{}).get('relationships',[]):
                            signature=(ident,edge['nature'],edge['target'],edge['view'])
                            if signature in seen:continue
                            seen.add(signature);relationships.append({'weakness_id':ident,**edge,'related_to_chunk_id':evidence.chunk_id,'catalog_source':taxonomy['source'],'version':taxonomy['version'],'scope':'authoritative taxonomy relationship; not an observed-system weakness assignment'})
                if relationships:response.routing['authoritative_weakness_relationships']=relationships[:8]
        response.status = suff_status if response.evidence else "no_evidence"
        if self.config.trace_candidates and 'candidate_trace' in response.routing:
            response.routing['candidate_trace']['selected'] = [e.chunk_id for e in response.evidence]
        return response

    def resolve(self, evidence: Evidence) -> bool:
        if not isinstance(evidence, Evidence):
            return False
        str_fields = (
            evidence.chunk_id,
            evidence.excerpt,
            evidence.content_hash,
            evidence.document_id,
            evidence.snapshot_id,
            evidence.title,
            evidence.section,
            evidence.license,
            evidence.source_url,
            evidence.source_revision,
            evidence.source_id,
            evidence.trust_tier,
        )
        if not all(isinstance(val, str) for val in str_fields):
            return False
        with connect(self.index.stores.knowledge_db, True) as db:
            doc_cols = {r[1] for r in db.execute("PRAGMA table_info(documents)")}
            if "trust_tier" in doc_cols:
                row = db.execute(
                    "SELECT c.text,c.text_hash,d.id,d.snapshot_id,d.title,d.section,d.license,d.source_url,"
                    "d.trust_tier,s.revision,s.source_id "
                    "FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id "
                    "WHERE c.id=? AND s.active=1 AND s.status='ready'",
                    (evidence.chunk_id,),
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT c.text,c.text_hash,d.id,d.snapshot_id,d.title,d.section,d.license,d.source_url,"
                    "'tier_1_authoritative',s.revision,s.source_id "
                    "FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id "
                    "WHERE c.id=? AND s.active=1 AND s.status='ready'",
                    (evidence.chunk_id,),
                ).fetchone()
        if evidence.provenance:
            with connect(self.index.stores.knowledge_db, True) as db:
                metadata_row = db.execute("SELECT * FROM documents WHERE id=?", (evidence.document_id,)).fetchone()
            stored_provenance = source_provenance({**dict(metadata_row), 'doc_type':metadata_row['type']}) if metadata_row else {}
            with connect(self.index.stores.knowledge_db, True) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='evidence_spans'").fetchone():
                    span = db.execute('SELECT chunk_id,start,end FROM evidence_spans WHERE chunk_id=?',(evidence.chunk_id,)).fetchone()
                    if span:
                        if metadata_row is None:
                            return False
                        stored_provenance['source_span'] = dict(span)
                        if metadata_row['body'][span['start']:span['end']] != evidence.excerpt:
                            return False
            if stored_provenance != evidence.provenance:
                return False
        return bool(
            row
            and row[0] == evidence.excerpt
            and row[1] == evidence.content_hash == digest(evidence.excerpt)
            and row[2] == evidence.document_id
            and row[3] == evidence.snapshot_id
            and row[4] == evidence.title
            and row[5] == evidence.section
            and row[6] == evidence.license
            and row[7] == evidence.source_url
            and row[8] == evidence.trust_tier
            and row[9] == evidence.source_revision
            and row[10] == evidence.source_id
        )
