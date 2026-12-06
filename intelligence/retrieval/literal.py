"""Literal source/control grounding and source-backed taxonomy references.

These helpers do not infer observed-system applicability or weakness assignment.
"""
from __future__ import annotations
from collections import defaultdict
import re
from typing import Any
from ..normalize.text import extract_content_tokens,normalized_words,stem_variants
from .scope import canonical_source

REFERENCE = re.compile(r'\b(?:RFC\s*[- ]?\s*\d{3,5}|(?:NIST\s+)?SP\s*800[- ]\d+[A-Za-z]?)\b',re.I)
CONTROL = re.compile(r'\b[A-Z]{2,8}(?:\.\d+){2,4}\b',re.I)
CONTROL_CONTEXT = re.compile(r'\b(?:NIST|OWASP|RFC|ISO|standard|framework|control|task|requirement|section)\b',re.I)

def words(text: str) -> tuple[str,...]:
    return tuple(re.findall(r'[a-z0-9]+',text.casefold()))

def normalize_reference(text: str) -> str:
    return ''.join(words(text)).removeprefix('nist')

def controls(text: str) -> list[str]:
    return list(dict.fromkeys(x.upper() for x in CONTROL.findall(text))) if CONTROL_CONTEXT.search(text) else []

def without_controls(text: str) -> str:
    return CONTROL.sub(' ',text) if CONTROL_CONTEXT.search(text) else text

def anchor_in(text: str, anchor: str, *, definition: bool = False) -> bool:
    suffix=r'\s*(?:\*\*)?\s*[:|]' if definition else r'(?![\w.])'
    return bool(re.search(r'(?<![\w.])'+re.escape(anchor)+suffix,text,re.I))

def guide_key(row: dict[str,Any]) -> tuple[str,...]:
    path,revision,edition=canonical_source(row['source_url']);p=row.get('provenance',{})
    return (row['source_id'],path,str(edition or p.get('document_version') or row.get('document_version') or ''),str(p.get('immutable_source_revision') or revision or row.get('revision') or row.get('snapshot_id') or ''))

def build_context(rows: dict[str,dict[str,Any]], labels: dict[str,str]) -> dict[str,Any]:
    refs=defaultdict(set);names=defaultdict(set);acronyms=defaultdict(set);editions=defaultdict(set);platforms=set();siblings=defaultdict(list)
    seen=set()
    for row in rows.values():
        source=row['source_id'];title=row.get('title','');p=row.get('provenance',{});version=p.get('document_version') or row.get('document_version')
        if version:editions[source].add(str(version))
        for ref in REFERENCE.findall(title):refs[normalize_reference(ref)].add(source)
        if row['document_id'] in seen:continue
        seen.add(row['document_id'])
        for label in [title,labels.get(source,'')]:
            if len(words(label))>=2:names[words(label)].add(source)
            for token in re.findall(r'\b[A-Z][A-Z0-9]{2,9}\b',label):acronyms[token].add(source)
        if source=='cwe':
            for text in [row.get('text','')]:
                for value in re.findall(r'\b(?:Language|Technology):\s*([^,\n|]+)',text):
                    value=value.strip()
                    if value and not value.casefold().startswith(('not ','other','any ')):platforms.add(value.casefold())
    # Chunk-level explicit references retain their own actual citation span.
    for cid,row in rows.items():
        if row['source_id']!='cwe':
            for ident in dict.fromkeys(re.findall(r'\bCWE-\d+\b',row.get('text',''))):siblings[guide_key(row)].append((ident,cid))
    return {'refs':dict(refs),'names':dict(names),'acronyms':dict(acronyms),'editions':dict(editions),'platforms':platforms,'references':dict(siblings)}

def source_references(selected_ids: list[str], rows: dict[str,dict[str,Any]], context: dict[str,Any], limit: int = 4) -> list[dict[str,str]]:
    """Only literal references from the same guide/revision, never semantic mappings."""
    result=[];seen=set()
    for selected in selected_ids:
        row=rows[selected]
        for ident,cid in context['references'].get(guide_key(row),[]):
            if cid not in rows or ident in seen:continue
            seen.add(ident);result.append({'weakness_id':ident,'reference_chunk_id':cid,'related_to_chunk_id':selected,'relation':'explicit_reference_in_same_source_guide','scope':'source reference, not a weakness assignment to the observed system'})
            if len(result)==limit:return result
    return result

def reference_context(text: str, context: dict[str,Any], eligible_sources: set[str]) -> dict[str,Any]:
    sources=set();spans=[];provider_candidates=[]
    for match in REFERENCE.finditer(text):
        found=context['refs'].get(normalize_reference(match[0]),set())&eligible_sources
        if found:sources.update(found);spans.append(match.span())
    explicit_acronym_scope=bool(controls(text) or REFERENCE.search(text) or re.search(r'\b(?:NIST|OWASP|framework|standard|handbook|guide|according to|v\d+(?:\.\d+)+)\b',text,re.I))
    for match in re.finditer(r'\b[A-Z][A-Z0-9]{2,9}\b',text):
        if not explicit_acronym_scope:continue
        found=context['acronyms'].get(match[0],set())&eligible_sources
        if len(found)==1:sources.update(found);spans.append(match.span())
        elif found:provider_candidates.append((found,match.span()))
    normalized=' '+' '.join(words(text))+' '
    for name,ids in context['names'].items():
        if len(name)>=3 and ' '+' '.join(name)+' ' in normalized:sources.update(ids&eligible_sources)
    if not sources:
        for found,span in provider_candidates:sources.update(found);spans.append(span)
    edition_values=set()
    for match in re.finditer(r'\bv(?:ersion)?\s*(\d+(?:\.\d+)+)\b',text,re.I):
        value=match[1]
        if any(value in context['editions'].get(s,set()) for s in sources):edition_values.add('v'+value);spans.append(match.span())
    clean=text
    for a,b in sorted(set(spans),reverse=True):clean=clean[:a]+' '+clean[b:]
    return {'sources':sources,'anchors':controls(text),'ignored_section_anchors':edition_values,'grounding_text':clean}

def technical_specificity(text: str, context: dict[str,Any]) -> bool:
    if REFERENCE.search(text) or controls(text):return True
    tokens=re.findall(r'[A-Za-z][A-Za-z0-9+_.-]*',text)
    if any(re.search(r'[A-Z]{2,}|[a-z][A-Z]|\d',t) for t in tokens):return True
    return any(re.search(r'(?<!\w)'+re.escape(p)+r'(?!\w)',text,re.I) for p in context['platforms'])

def anchored_partial(text: str, ids: list[str], rows: dict[str,dict[str,Any]], scores: dict[str,float], scope: dict[str,Any], min_cosine: float, min_overlap: float) -> tuple[list[str],dict[str,Any]]:
    if not scope['sources'] and not scope['anchors']:return [],{}
    topic=extract_content_tokens(without_controls(scope['grounding_text']));topic=[t for t in topic if len(t)>=3 and not t.isnumeric()]
    if len(topic)<2:return [],{}
    good=[];found=set()
    for cid in ids:
        row=rows[cid];matched=[a for a in scope['anchors'] if anchor_in(row['text'],a)]
        if scope['sources'] and row['source_id'] not in scope['sources']:continue
        if scope['anchors'] and not matched:continue
        if scores.get(cid,-1)<min_cosine:continue
        body=normalized_words(row['text']);hits={t for t in topic if (stem_variants(t)|normalized_words(t)) & body};overlap=len(hits)/len(set(topic))
        if len(hits)<2 or overlap<min_overlap:continue
        good.append(cid);found.update(matched)
    return good,{'literal_source_ids':sorted(scope['sources']),'requested_control_anchors':scope['anchors'],'matched_control_anchors':sorted(found),'missing_control_anchors':sorted(set(scope['anchors'])-found),'scope':'partial source-backed evidence; complete answer and observed-system applicability are not established'}
