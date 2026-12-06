"""Source-faithful experimental spans; never decode tokens into citation text."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any, Iterator


@dataclass(frozen=True)
class Span:
    id: str
    document_id: str
    revision: str
    start: int
    end: int
    text: str
    context: str
    embedding_input: str
    input_tokens: int


def faithful_spans(body: str, document_id: str, revision: str, context: str,
                   tokenizer: Any, *, budget: int = 360, overlap: int = 50,
                   paragraphs: bool = False, fast_bound: bool = False) -> Iterator[Span]:
    """Partition stored body, including whitespace/Unicode, with full input accounting.

    Fidelity is to the stored normalized body, not an upstream original. Every
    character is covered. Offset mappings are hints only: actual concatenated
    input is retokenized, including special tokens, before publication.
    """
    if not 0 <= overlap < budget <= 512:
        raise ValueError("Invalid span budget/overlap")
    prefix = context + "\n" if context else ""
    if len(tokenizer(prefix, add_special_tokens=True)["input_ids"]) >= budget - overlap:
        raise ValueError("Context leaves insufficient evidence budget")
    offsets = tokenizer(body, add_special_tokens=False, return_offsets_mapping=True,
                        verbose=False)["offset_mapping"]
    offsets = [(a, b) for a, b in offsets if b > a]
    if not body:
        return
    start = 0
    while start < len(body):
        remaining = [(a, b) for a, b in offsets if b > start]
        allowance = budget - len(tokenizer(prefix, add_special_tokens=True)["input_ids"]) + 8 if fast_bound else budget
        end = remaining[min(allowance - 1, len(remaining) - 1)][1] if remaining else len(body)
        if end >= (remaining[-1][1] if remaining else 0):
            end = len(body)
        if paragraphs and end < len(body):
            bounds = [m.end() + start for m in re.finditer(r"\n\s*\n", body[start:end])]
            if bounds and bounds[-1] > start + (end - start) // 2:
                end = bounds[-1]
        while end > start:
            text = body[start:end]
            count = len(tokenizer(prefix + text, add_special_tokens=True, verbose=False)["input_ids"])
            if count <= budget:
                break
            # Character fallback handles normalization and special-token boundaries.
            end -= 1
        if end <= start:
            raise ValueError("Evidence cannot fit without truncation")
        key = f"{document_id}\0{revision}\0{hashlib.sha256(body.encode()).hexdigest()}\0{start}:{end}"
        yield Span(hashlib.sha256(key.encode()).hexdigest(), document_id, revision,
                   start, end, text, context, prefix + text, count)
        if end == len(body):
            break
        covered = [(a, b) for a, b in offsets if a >= start and b <= end]
        next_start = covered[-overlap][0] if overlap and len(covered) > overlap else end
        start = max(start + 1, next_start)


def expand_span(body: str, span: Span, neighbors: list[Span], max_chars: int = 4000) -> dict[str, Any]:
    """Bounded same-document expansion, retaining separate citation boundaries."""
    selected = [span]
    for candidate in sorted(neighbors, key=lambda s: abs(s.start - span.start)):
        if candidate.document_id != span.document_id or candidate.revision != span.revision:
            continue
        start = min(s.start for s in selected + [candidate])
        end = max(s.end for s in selected + [candidate])
        if end - start <= max_chars and candidate.id != span.id:
            selected.append(candidate)
    return {"spans": [{"id": s.id, "start": s.start, "end": s.end,
                       "text": body[s.start:s.end]} for s in sorted(selected, key=lambda s: s.start)],
            "expanded": len(selected) > 1}
