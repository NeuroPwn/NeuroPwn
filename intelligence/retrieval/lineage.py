"""Exact source-document lineage for diagnostics, never an acceptance waiver."""
from __future__ import annotations
from .scope import canonical_source


def exact_equivalence(left: dict, right: dict) -> tuple[bool, str]:
    if left['source_id'] != right['source_id']:return False,'different_source'
    lp,lr,le = canonical_source(left['source_url']);rp,rr,re = canonical_source(right['source_url'])
    if lp != rp or left['section'].casefold() != right['section'].casefold():return False,'different_path_or_section'
    if left['body'] != right['body']:return False,'different_text'
    # A repository revision is not a semantic edition. A path-pinned equal
    # edition plus exact text proves compatibility; unknown rolling revisions
    # remain proposed, never silently accepted as the same version.
    if lr and rr and lr == rr:return True,'same_revision_exact_text'
    if le and re and le == re:return True,'same_path_edition_exact_text'
    if left.get('document_version') and left.get('document_version') == right.get('document_version') and not (lr and rr and lr != rr):return True,'same_document_version_exact_text'
    if not lr and not rr and left.get('revision') == right.get('revision'):return True,'same_source_revision_exact_text'
    return False,'version_compatibility_requires_review'
