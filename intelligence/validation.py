"""Shared, side-effect-free validation at read-only public boundaries."""
from __future__ import annotations

import re

QUERY_MODES = ('fts', 'semantic', 'hybrid', 'weighted_hybrid', 'adaptive')


def bounded_integer(value: object, name: str, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError(f'{name} must be an integer between 1 and {maximum}')


def string_list(value: object, name: str) -> None:
    if value is not None and (not isinstance(value, list) or not all(isinstance(item, str) for item in value)):
        raise ValueError(f'{name} must be a list of strings')


def bounded_text(value: object, name: str, maximum: int) -> None:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ValueError(f'{name} must be a non-empty string (<= {maximum} chars)')


def normalize_cve(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', value.strip().upper()):
        raise ValueError('Exact CVE identifier required (CVE-YYYY-NNNN)')
    return value.strip().upper()


def validate_query(text: object, *, mode: object, top_k: object, source_ids: object = None,
                   types: object = None, trust_tiers: object = None, rerank: object = None,
                   max_bytes: int = 16384, max_top_k: int = 20) -> None:
    # Empty text retains the established Python no-evidence contract. MCP requires
    # a non-empty request separately, as advertised by its existing tool schema.
    if not isinstance(text, str) or len(text.encode('utf-8')) > max_bytes:
        raise ValueError('Query must be a string within the configured max_query_bytes UTF-8 limit')
    if not isinstance(mode, str) or mode not in QUERY_MODES:
        raise ValueError('Invalid query mode')
    bounded_integer(top_k, 'top_k', max_top_k)
    for value, name in ((source_ids, 'source_ids'), (types, 'types'), (trust_tiers, 'trust_tiers')):
        string_list(value, name)
    if rerank is not None and not isinstance(rerank, bool):
        raise ValueError('rerank must be boolean')


def validate_product(product: object, *, version: object, cve_id: object,
                     ecosystem: object, limit: object) -> None:
    bounded_text(product, 'product', 256)
    bounded_integer(limit, 'limit', 50)
    for value, name, maximum in ((version, 'version', 128), (ecosystem, 'ecosystem', 64)):
        if value is not None:
            bounded_text(value, name, maximum)
    if cve_id is not None:
        normalize_cve(cve_id)
