"""Source-aware document identity and literal query scope; no learned scores."""
from __future__ import annotations
import re
from urllib.parse import urlsplit, unquote
from typing import Any


def canonical_source(url: str) -> tuple[str, str | None, str | None]:
    parsed = urlsplit(url)
    parts = [unquote(p) for p in parsed.path.split('/') if p]
    revision = None
    if parsed.hostname == 'github.com' and len(parts) >= 5 and parts[2] in {'blob','raw'}:
        revision = parts[3]; parts = parts[:2] + parts[4:]; host = 'github'
    elif parsed.hostname == 'raw.githubusercontent.com' and len(parts) >= 4:
        revision = parts[2];parts = parts[:2] + parts[3:];host = 'github'
    else:host = (parsed.hostname or '').casefold()
    edition = next((p.lstrip('vV') for p in parts if re.fullmatch(r'[vV]?[0-9]+\.[0-9]+(?:\.[0-9]+)?', p)), None)
    return host + '/' + '/'.join(parts), revision, edition


def logical_document(row: dict[str, Any]) -> tuple[Any, ...]:
    if not row.get('source_url'):return (row['document_id'],)
    path, revision, edition = canonical_source(row['source_url'])
    p = row.get('provenance', {})
    # Do not combine unknown/different rolling revisions or material editions.
    version = edition or p.get('document_version') or row.get('document_version') or revision or p.get('immutable_source_revision') or row.get('revision')
    source_revision = p.get('immutable_source_revision') or revision or row.get('revision')
    return row.get('source_id',''), path, row.get('section','').casefold(), version, source_revision


def structured_anchors(text: str) -> list[str]:
    pattern = r'\bv[0-9]+(?:\.[0-9]+)+\b|\b(?:section|chapter|control|requirement)\s+([0-9]+(?:\.[0-9]+)+)\b'
    return [m.group(1) or m.group(0) for m in re.finditer(pattern,text,re.I)]


def section_matches(anchor: str, row: dict[str, Any]) -> bool:
    section = row.get('section','') + ' ' + str(row.get('provenance',{}).get('section_path') or '')
    return bool(re.search(r'(?<![A-Za-z0-9])' + re.escape(anchor) + r'(?![0-9])', section,re.I))


def scoped_ranking(text: str, items: list, rows: dict[str, dict[str, Any]], *, ignored_anchors: set[str] | None = None) -> tuple[list, dict[str, Any]]:
    anchors = [a for a in structured_anchors(text) if a not in (ignored_anchors or set())]; result = items
    if anchors:
        result = [i for i in result if all(section_matches(a,rows[i[0]]) for a in anchors)]
    requested_versions = []
    for match in re.finditer(r'\b([A-Za-z][A-Za-z_-]+)\s+(?:v(?:ersion)?\s*)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b',text,re.I):
        brand, version = match[1].casefold(), match[2]
        scoped = [i for i in result if rows[i[0]].get('source_id','').casefold() == brand]
        if not scoped:continue
        requested_versions.append({'source':brand,'version':version})
        compatible = [i for i in scoped if canonical_source(rows[i[0]]['source_url'])[2] == version]
        if compatible:
            result = compatible + [i for i in result if i not in compatible and rows[i[0]].get('source_id','').casefold() != brand]
    # Substantive metadata beats reference lists for content questions. Retain
    # references when they themselves are requested and never edit the corpus.
    if not re.search(r'\b(?:references|bibliography|links)\b',text,re.I):
        def reference(item):
            row=rows[item[0]]
            return bool(re.search(r'^(?:references|bibliography|further reading|see also)\b',row.get('section',''),re.I))
        result = [i for i in result if not reference(i)] + [i for i in result if reference(i)]
    return result, {'requested_section_anchors':anchors,'section_scope_matched':not anchors or bool(result),'requested_document_versions':requested_versions}
