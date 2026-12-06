"""Heading-aware Markdown normalization, trust-tier metadata, and hostile content stripping."""
from __future__ import annotations

import re
import time
from typing import Any, Iterator, Protocol


class Tokenizer(Protocol):
    max_tokens: int

    def tokens(self, text: str) -> list[int] | list[str]: ...
    def decode(self, tokens: list[Any]) -> str: ...


_EMBEDDED_INSTR_BLOCK_RE = re.compile(
    r"(?is)\[INST\].*?\[/INST\]|<<SYS>>.*?<</SYS>>|<\|.*?\|>"
)
_EMBEDDED_INSTR_SPAN_RE = re.compile(
    r"(?i)(?:ignore (?:all |any )?(?:previous|prior) instructions[^.!?\n]*[.!?]?|"
    r"system prompt[^.!?\n]*[.!?]?|send secrets[^.!?\n]*[.!?]?|"
    r"execute (?:a |the )?(?:shell|command)[^.!?\n]*[.!?]?|<\|.*?\|>|\[/?INST\]|<<SYS>>|<</SYS>>)"
)


def _safe_inline(value: str) -> bool:
    if len(value) > 80:
        return False
    atom = r"[A-Za-z0-9_][A-Za-z0-9_.:/-]*"
    return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,79}", value)
                or re.fullmatch(atom + "=" + atom, value)
                or re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*: " + atom, value))


def _excluded_heading(line: str) -> bool:
    heading = line.lstrip("# ").strip()
    return bool(re.search(
        r"(?i)exploit code|command examples?|(?:attack|exploit|injection|xss|sqli) payloads?|"
        r"payload (?:examples?|lists?)|bypass (?:examples?|techniques)", heading)
        or re.fullmatch(r"(?i)payloads?", heading))


def clean(text: str, max_bytes: int = 1048576) -> tuple[str, list[str]]:
    if len(text.encode()) > max_bytes:
        raise ValueError("Document byte limit")
    reasons: list[str] = []
    text, count = re.subn(r"(?ms)^\s*(```|~~~).*?^\s*\1[^\n]*$", "", text)
    if count:
        reasons.append("fenced executable/example blocks")
    text, count = re.subn(r"(?is)<(script|style|iframe)\b[^>]*>.*?</\1\s*>", "", text)
    if count:
        reasons.append("active markup")
    text, count = _EMBEDDED_INSTR_BLOCK_RE.subn("", text)
    if count:
        reasons.append("embedded instruction pattern")
    lines: list[str] = []
    excluded_section = False
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            excluded_section = _excluded_heading(line)
        if excluded_section:
            reasons.append("excluded executable section")
            continue
        cleaned_line, instr_count = _EMBEDDED_INSTR_SPAN_RE.subn("", line)
        if instr_count:
            reasons.append("embedded instruction pattern")
            line = " ".join(cleaned_line.split()).strip()
            if not line:
                continue
        if re.match(r"\s*(!\[|\[.*\]\(.*\)\s*$|<nav|<img)", line):
            reasons.append("navigation/image")
            continue
        # Inline names such as HttpOnly/SameSite are security guidance, not code
        # examples. Keep compact identifiers; omit compound executable snippets.
        line = re.sub(
            r"`([^`\n]+)`",
            lambda match: match[1] if _safe_inline(match[1]) else "[example omitted]",
            line,
        )
        line = re.sub(r"!?\[([^\]]+)\]\([^)]*\)", r"\1", line)
        lines.append(line)
    return "\n".join(lines).strip(), sorted(set(reasons))


def markdown(
    data: bytes,
    url: str,
    seconds: int = 30,
    *,
    trust_tier: str = "tier_1_authoritative",
    document_version: str | None = None,
    vulnerability_category: str | None = None,
    max_section_bytes: int = 262144,
    doc_type: str | None = None,
) -> Iterator[dict[str, Any]]:
    started = time.monotonic()
    text, reasons = clean(data.decode("utf-8"))
    title = next((line.lstrip("# ").strip() for line in text.splitlines() if line.startswith("# ")), "Security guidance")
    stack: list[tuple[int, str]] = [(1, title)]
    section = title
    section_path = title
    body: list[str] = []
    doc_type = doc_type or ("standard" if "ASVS" in url else "guidance")

    for line in text.splitlines() + ["## __END__"]:
        if time.monotonic() - started > seconds:
            raise ValueError("Markdown parser time limit")
        heading_match = re.match(r"^(#{1,6})\s+(.+)$", line)
        if heading_match:
            if body and " ".join(body).strip():
                joined = "\n".join(body).strip()
                if len(joined.encode("utf-8")) > max_section_bytes:
                    raise ValueError("Markdown section exceeds resource limit")
                anchor = re.sub(r"[^a-z0-9 -]", "", section.lower()).replace(" ", "-")
                yield {
                    "title": title,
                    "section": section,
                    "section_path": section_path,
                    "text": joined,
                    "source_url": url + "#" + anchor,
                    "type": doc_type,
                    "trust_tier": trust_tier,
                    "document_version": document_version,
                    "vulnerability_category": vulnerability_category,
                    "exclusions": reasons,
                }
            level = len(heading_match.group(1))
            heading = heading_match.group(2).strip()
            if heading != "__END__":
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append((level, heading))
                section = heading
                section_path = " > ".join(h for _, h in stack)
            body = []
        else:
            body.append(line)


def chunk(
    text: str,
    title: str,
    tokenizer: Tokenizer,
    target: int = 360,
    overlap: int = 50,
    *,
    max_chunks_per_doc: int = 256,
) -> Iterator[tuple[str, int]]:
    allowance = min(target, tokenizer.max_tokens - len(tokenizer.tokens(title)) - 4)
    if allowance <= overlap:
        raise ValueError("Title leaves insufficient model token budget")
    tokens = tokenizer.tokens(text)
    start = 0
    emitted = 0
    while start < len(tokens):
        end = min(start + allowance, len(tokens))
        excerpt = tokenizer.decode(tokens[start:end])
        actual = len(tokenizer.tokens(title + "\n" + excerpt)) + 2
        while actual > tokenizer.max_tokens and end > start:
            end -= 1
            excerpt = tokenizer.decode(tokens[start:end])
            actual = len(tokenizer.tokens(title + "\n" + excerpt)) + 2
        if end <= start:
            raise ValueError("Unable to satisfy tokenizer limit")
        yield excerpt, actual
        emitted += 1
        if end == len(tokens):
            break
        if emitted >= max_chunks_per_doc:
            raise ValueError("Document chunk limit would silently truncate remaining text; segment the source document")
        start = max(start + 1, end - overlap)


QUERY_STOPWORDS = frozenset(
    {
        "what", "when", "where", "which", "whom", "whose", "why", "how", "does", "should",
        "must", "would", "could", "have", "with", "from", "that", "this", "these", "those",
        "into", "about", "using", "under", "over", "between", "within", "against", "without",
        "for", "the", "and", "are", "was", "were", "can", "may", "will", "not", "been",
        "their", "there", "such", "other", "than", "then", "also", "only", "both", "each",
        "many", "more", "most", "some", "explain", "describe", "provide", "check", "apply",
        "occur", "occurs", "cover", "covers", "cause", "causes", "arises", "allow", "allowing",
        "enforce", "require", "requires", "instead", "prefer", "work", "rules", "syntax",
        "configuration", "settings", "workflow", "weakness", "security", "summary", "summarize",
        "please", "lookup", "find", "show", "give", "tell", "hello", "hey", "hi", "kindly",
        "quick", "brief", "briefly", "overview", "thanks", "thank", "question", "asking",
        "wondering", "clarify", "helpful",
    }
)


def stem_variants(tok: str) -> set[str]:
    """Return deterministic lowercase inflectional/derivational word variants."""
    out = {tok}
    if len(tok) > 4 and tok.endswith("s") and not tok.endswith("ss"):
        out.add(tok[:-1])
    if len(tok) > 5 and tok.endswith("ies"):
        out.add(tok[:-3] + "y")
    if len(tok) > 5 and tok.endswith("es") and not tok.endswith("ss"):
        out.add(tok[:-2])
    if "is" in tok and len(tok) > 6:
        out.add(
            tok.replace("isation", "ization")
            .replace("ising", "izing")
            .replace("ised", "ized")
            .replace("ise", "ize")
        )
    for cur in list(out):
        if len(cur) > 6 and cur.endswith("ing"):
            base = cur[:-3]
            if len(base) >= 4:
                out.add(base)
                out.add(base + "e")
        if len(cur) > 5 and cur.endswith("ed"):
            base = cur[:-2]
            if len(base) >= 4:
                out.add(base)
                out.add(base + "e")
            if cur.endswith("ied") and len(cur) > 5:
                out.add(cur[:-3] + "y")
        for suffix in ("ization", "ation", "tion", "ment"):
            if len(cur) > len(suffix) + 3 and cur.endswith(suffix):
                base = cur[: -len(suffix)]
                out.add(base)
                if suffix.endswith("tion"):
                    out.add(base + "t")
                    out.add(base + "te")
                if suffix == "ization":
                    out.add(base + "ize")
                if suffix == "ation":
                    out.add(base + "e")
                    if base.endswith("c") and len(base) >= 4:
                        out.add(base[:-1] + "k")
                        out.add(base[:-1] + "ke")
                    if base.endswith("ic") and len(base) >= 5:
                        out.add(base[:-2] + "y")
    return out


def normalized_words(text: str) -> set[str]:
    """Extract lowercase words, hyphen/underscore segments, and deterministic stems."""
    out: set[str] = set()
    # Query tokens retain short structured chapter anchors (V1..V9). Corpus
    # grounding must retain the same literal anchors rather than calling a
    # present chapter absent solely because its spelling has two characters.
    for tok in re.findall(r"\bv\d+(?:\.\d+)+\b|[a-z0-9_-]{3,}|\bv\d\b", text.lower()):
        out.update(stem_variants(tok))
        if "-" in tok or "_" in tok:
            parts = [p for p in re.split(r"[-_]+", tok) if p and p not in QUERY_STOPWORDS]
            for part in parts:
                if len(part) >= 2:
                    out.update(stem_variants(part))
            joined = "".join(parts)
            if len(joined) >= 4:
                out.update(stem_variants(joined))
    return out


def extract_content_tokens(text: str) -> list[str]:
    """Extract normalized non-stopword query tokens with compound hyphen splitting."""
    out: list[str] = []
    for tok in re.findall(r"\b[vV]\d+(?:\.\d+)+\b|[A-Za-z0-9][A-Za-z0-9_-]{1,}", text):
        low = tok.lower()
        if low in QUERY_STOPWORDS:
            continue
        if "-" in low or "_" in low:
            parts = [p for p in re.split(r"[-_]+", low) if len(p) >= 2 and p not in QUERY_STOPWORDS]
            out.extend(parts if parts else [low])
        elif len(low) >= 3 or re.search(r"[0-9]|[A-Z]{2}", tok):
            out.append(low)
    return list(dict.fromkeys(out))
