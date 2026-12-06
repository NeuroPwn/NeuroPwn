"""Bounded lexical candidate discovery and provenance-preserving product union."""
from __future__ import annotations

from collections import defaultdict
from contextlib import contextmanager
from typing import Iterator
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from .diagnostics import record, enabled as trace_enabled


@contextmanager
def _open(path: Path) -> Iterator[sqlite3.Connection]:
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA temp_store=MEMORY')
    try:
        yield db
    finally:
        db.close()


def _words(text: str) -> list[str]:
    return re.findall(r'[a-z0-9]+', text.casefold())


def _terms(query: str) -> list[str]:
    from ..normalize.text import QUERY_STOPWORDS
    omit = QUERY_STOPWORDS | {'vulnerability','vulnerabilities','cve','cves','affected','vulnerable','flaw','flaws','might','associated','records','record','software'}
    return list(dict.fromkeys(t for t in _words(query) if len(t) >= 3 and t not in omit))


def _variants(term: str) -> list[str]:
    # Inflections only; do not invent package/vendor aliases or rewrite IDs.
    result = [term]
    if len(term) > 5 and term.endswith('ies'):
        result.append(term[:-3] + 'y')
    elif len(term) > 4 and term.endswith('s') and not term.endswith('ss'):
        result.append(term[:-1])
    return result


@lru_cache(maxsize=8192)
def _frequency(path: str, stamp: int, term: str) -> int:
    with _open(Path(path)) as db:
        row = db.execute('SELECT sum(doc) FROM vocabulary WHERE term=?', (term,)).fetchone()
        return int(row[0] or 0)


def _resolved_projection(db: sqlite3.Connection, metadata: dict[str, Any], found: dict[str, float], truncated: bool) -> dict[str, Any]:
    candidates = []
    for cve, score in found.items():
        ids = [r[0] for r in db.execute('SELECT id FROM search_docs WHERE cve_id=?', (cve,))]
        handles = [dict(r) for rid in ids for r in db.execute('SELECT assertion_id,snapshot_id,raw_record_hash FROM handles WHERE search_id=?', (rid,))]
        handles.sort(key=lambda h: h['assertion_id'])
        candidates.append({'cve_id': cve, 'score': score, 'assertions': handles,
                           'identity': 'unverified_discovery_hint', 'applicability': 'unknown'})
    return {'candidates': candidates, 'truncated': truncated, 'coverage': metadata,
            'exposure': 'unknown', 'ambiguity': 'Identity and applicability require authoritative resolution'}


def discover(path: Path, query: str, generation: str, *, limit: int = 20) -> dict[str, Any]:
    if isinstance(limit, bool) or not 1 <= limit <= 100 or not query.strip() or len(query) > 4096:
        raise ValueError('Invalid discovery query/limit')
    if len(set(_words(query))) > 64:
        raise ValueError('Discovery query exceeds 64 distinct terms; refine the query')
    with _open(path) as db:
        metadata = json.loads(db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()[0])
        if metadata['generation'] != generation:
            raise ValueError('Discovery projection belongs to another generation')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='search_docs'").fetchone():
            # Preserve the small original prototype contract.
            terms = _words(query)
            if not terms:
                raise ValueError('No searchable terms')
            expression = ' OR '.join('"'+t+'"' for t in terms)
            grouped: dict[str, dict[str, Any]] = {}
            truncated = False
            for cve, aid, sid, score in db.execute('SELECT cve_id,assertion_id,snapshot_id,bm25(discovery) FROM discovery WHERE discovery MATCH ? ORDER BY bm25(discovery)', (expression,)):
                if cve not in grouped:
                    if len(grouped) == limit:
                        truncated = True
                        continue
                    grouped[cve] = {'cve_id':cve,'score':score,'assertions':[],'identity':'unverified_discovery_hint','applicability':'unknown'}
                grouped[cve]['assertions'].append({'assertion_id':aid,'snapshot_id':sid})
            return {'candidates':list(grouped.values()),'truncated':truncated,'coverage':metadata,'exposure':'unknown','ambiguity':'requires authoritative identity resolution'}
        terms = _terms(query)
        total = int(metadata.get('search_documents', metadata.get('assertions', 632897)))
        frequencies: dict[str, int] = {}
        stamp = path.stat().st_mtime_ns
        for term in terms:
            for variant in _variants(term):
                frequencies[variant] = _frequency(str(path.resolve()), stamp, variant)
        # Every expensive FTS scan has an independently frequency-bounded anchor.
        seeds = sorted((t for t, n in frequencies.items() if 0 < n <= 12000), key=lambda t: (frequencies[t], t))[:6]
        all_terms = list(dict.fromkeys(t for t in frequencies if frequencies[t]))
        pool: dict[int, dict[str, Any]] = {}
        expressions = []
        interrupted = False
        started = time.perf_counter()
        db.set_progress_handler(lambda: int(time.perf_counter()-started > .070), 1000)
        def retrieve(relaxed: bool) -> None:
            nonlocal interrupted
            for seed in seeds:
                others = [t for t in all_terms if t != seed]
                expression = '"'+seed+'"'
                if others and not relaxed:
                    expression += ' AND (' + ' OR '.join('"'+t+'"' for t in others) + ')'
                # Rank all original terms within the bounded seed population.
                if relaxed and others:
                    expression = '('+expression+') AND ('+' OR '.join('"'+t+'"' for t in all_terms)+')'
                expressions.append({'expression':expression,'anchor_df':frequencies[seed],'relaxed':relaxed,'row_limit':48})
                try:
                    for row in db.execute('SELECT rowid,rank FROM discovery WHERE discovery MATCH ? ORDER BY rank LIMIT 48', (expression,)):
                        rid = row[0]
                        if rid not in pool:
                            doc = db.execute('SELECT * FROM search_docs WHERE id=?', (rid,)).fetchone()
                            pool[rid] = dict(doc)
                            pool[rid]['seed_rank'] = len(pool)
                except sqlite3.OperationalError as exc:
                    if 'interrupt' not in str(exc).lower():
                        raise
                    interrupted = True
                    return
        retrieve(False)
        strict_count = len({r['cve_id'] for r in pool.values()})
        relaxed = strict_count < min(12, max(3, limit)) and not interrupted
        if relaxed:
            retrieve(True)
        db.set_progress_handler(None, 0)
        groups = []
        for row in pool.values():
            words = set(_words((row['description'] or '')+' '+(row['identity'] or '')))
            matched = [t for t in terms if words.intersection(_variants(t))]
            weights = {t: math.log1p(total/max(1, min((frequencies.get(v, 0) or total) for v in _variants(t)))) for t in terms}
            score = sum(weights[t] for t in matched)/max(1e-9, sum(weights.values()))
            # No unrestricted single generic term can flood a long query.
            if len(terms) > 2 and len(matched) < 2:
                continue
            row['score'] = score + .025/(1+row['seed_rank'])
            row['matched_terms'] = matched
            groups.append(row)
        groups.sort(key=lambda r: (-r['score'], r['cve_id'], r['id']))
        found: dict[str, float] = {}
        for row in groups:
            found.setdefault(row['cve_id'], row['score'])
        final = dict(list(found.items())[:limit])
        metadata = {**metadata,'query_relaxed':relaxed,'query_terms_used':terms,
                    'strategy':'frequency-bounded disjunctive seed union','search_incomplete':interrupted,
                    'candidate_rows':len(pool),'candidate_cves':len(found)}
        if trace_enabled():
            record({'route':'discovery','query':query,'expressions':expressions,'lexical_candidates':[
                {'cve_id':r['cve_id'],'rowid':r['id'],'score':r['score'],'matched_terms':r['matched_terms']} for r in groups],
                'strict_count':strict_count,'query_relaxed':relaxed,'search_incomplete':interrupted,'final':list(final)})
        return _resolved_projection(db, metadata, final, interrupted or len(found)>limit)
def resolve_candidates(result: dict[str, Any], structured: Path) -> dict[str, Any]:
    """Resolve every projected assertion by immutable source handle and record hash."""
    with sqlite3.connect(structured.resolve().as_uri()+'?mode=ro',uri=True) as db:
        db.row_factory = sqlite3.Row
        for candidate in result['candidates']:
            assertions = []
            for handle in candidate['assertions']:
                row = db.execute("SELECT a.id,a.cve_id,a.snapshot_id,a.description,a.status,a.raw_record_hash,s.source_id,s.revision,o.canonical_url source_url,o.license_url,o.license_status FROM cve_assertions a JOIN snapshots s ON s.id=a.snapshot_id JOIN sources o ON o.id=s.source_id WHERE a.id=? AND a.snapshot_id=? AND s.active=1 AND s.status='ready'",(handle['assertion_id'],handle['snapshot_id'])).fetchone()
                if row is None or row['cve_id'] != candidate['cve_id'] or row['raw_record_hash'] != handle['raw_record_hash']:
                    raise ValueError('Discovery assertion binding mismatch')
                assertion = dict(row)
                assertion['weaknesses'] = [r[0] for r in db.execute('SELECT cwe_id FROM weaknesses WHERE assertion_id=?',(row['id'],))]
                assertion['references'] = [r[0] for r in db.execute('SELECT url FROM "references" WHERE assertion_id=?',(row['id'],))]
                assertions.append(assertion)
            candidate['source_assertions'] = assertions
    return result




def affected_identity(row: dict[str, Any]) -> dict[str, str]:
    """Extract coordinates from THIS affected row, never from a sibling product."""
    raw = row.get('conditions') or row.get('raw')
    if raw is None:
        raw = json.loads(row.get('raw_json') or '{}')
    if not isinstance(raw, dict):
        raw = {}
    package = raw.get('package') or {}
    if not isinstance(package, dict):
        package = {}
    vendor,product='',''
    if raw.get('criteria'):
        from ..normalize.cpe import parse_cpe
        try:
            cpe=parse_cpe(raw['criteria']);vendor=cpe['vendor'].literal or '';product=cpe['product'].literal or ''
        except ValueError:
            pass
    return {'vendor':str(row.get('vendor') or vendor),'product':str(row.get('product') or product),
            'ecosystem':str(row.get('ecosystem') or package.get('ecosystem') or ''),
            'coordinate':str(raw.get('packageName') or package.get('name') or ''),
            'purl':str(raw.get('purl') or package.get('purl') or '')}


def identity_strength(query: str, identity: dict[str, Any], ecosystem: str | None = None) -> tuple[int, str]:
    from ..normalize.applicability import _product_identity_matches
    q = ' '.join(query.casefold().split())
    eco = str(identity.get('ecosystem') or '').casefold()
    purl = str(identity.get('purl') or '')
    if ecosystem and eco != ecosystem.casefold():
        purl_eco = purl.split('/',1)[0].removeprefix('pkg:').casefold()
        aliases = {'pypi':'pypi','npm':'npm','maven':'maven','nuget':'nuget'}
        if aliases.get(purl_eco) != ecosystem.casefold():
            return 0, 'ecosystem_mismatch'
    norm = lambda s: ' '.join(_words(str(s)))
    package_exact = any(q == str(identity.get(k) or '').casefold() and q for k in ['coordinate','purl'])
    if package_exact and (ecosystem or re.search(r'[:/@]', q)):
        return 5, 'exact_package'
    product = str(identity.get('product') or '')
    vendor = str(identity.get('vendor') or '')
    if norm(q) == norm(vendor+' '+product) and vendor and product:
        return 5, 'exact_vendor_product'
    if norm(q) == norm(product) and product:
        return 4, 'exact_product'
    if vendor and norm(q) == norm(vendor):
        return 2, 'vendor_only_ambiguous'
    if package_exact:
        # A bare dependency name inside an OS/distribution affected row does
        # not identify the unscoped upstream product or its version semantics.
        return 2, 'unscoped_package_hint'
    fields = [vendor,product,str(identity.get('coordinate') or ''),purl]
    if _product_identity_matches(query, fields):
        literal = set(_words(query)) <= set(_words(' '.join(fields)))
        return (3,'qualified_tokens') if literal else (2,'uncertain_name_variant')
    return 0, 'identity_mismatch'


def _scope(row: dict[str, Any]) -> tuple[str, ...]:
    from ..normalize.applicability import normalize_version_scheme
    raw = row.get('conditions') or {}
    criteria = str(raw.get('criteria') or '')
    # CPE update/edition/environment constraints and explicit platform scopes
    # remain separate. Sources within an identical scope can contradict.
    cpe_scope = criteria.split(':')[6:] if criteria else []
    return (str(row.get('vendor') or '').casefold(), str(row.get('product') or '').casefold(),
            str(row.get('ecosystem') or '').casefold(),normalize_version_scheme(row.get('version_scheme'),row.get('ecosystem')),
            json.dumps(cpe_scope,sort_keys=True),json.dumps(raw.get('configuration_context'),sort_keys=True),
            json.dumps({k:raw[k] for k in ('platforms','modules','programFiles','programRoutines','environment','edition','distro') if k in raw},sort_keys=True))


def aggregate_assertions(assertions: list[dict[str, Any]]) -> dict[str, Any]:
    scoped: dict[tuple[str,...], list[dict[str, Any]]] = defaultdict(list)
    hints=[]
    for row in assertions:
        if row.get('identity_strength',3)<3:
            hints.append(row)
            continue
        scoped[_scope(row)].append(row)
    assessments = []; conflict = False
    for scope, rows in scoped.items():
        # NVD version predicates in a known OR-only assertion are alternatives,
        # not independent affected/unaffected source claims. Missing tree paths,
        # AND/negation, or different assertions do not qualify for this union.
        by_assertion: dict[tuple[str,str,str],list[dict[str,Any]]] = defaultdict(list)
        states=set()
        for row in rows:
            raw=row.get('conditions') or {};ctx=raw.get('configuration_context')
            known_or=(row.get('source_id')=='nvd' and row.get('assertion_id') and raw.get('criteria') and raw.get('vulnerable') is True and ctx and all(c.get('operator')=='OR' and c.get('negate') is False for c in ctx))
            if known_or:by_assertion[(row['source_id'],row['snapshot_id'],row['assertion_id'])].append(row)
            else:states.add(row['applicability'])
        for alternatives in by_assertion.values():
            values={row['applicability'] for row in alternatives}
            states.add('affected' if 'affected' in values else 'potentially_affected' if 'potentially_affected' in values else 'unknown' if 'unknown' in values else 'not_affected')
        contradictory = 'affected' in states and 'not_affected' in states
        conflict |= contradictory
        state = 'unknown' if contradictory else 'affected' if 'affected' in states else 'potentially_affected' if 'potentially_affected' in states else 'unknown' if 'unknown' in states else 'not_affected'
        assessments.append({'scope':list(scope),'applicability':state,'conflicting':contradictory,
                            'incomplete':'unknown' in states,'sources':sorted({r['source_id'] for r in rows})})
    states = {r['applicability'] for r in assessments}
    scope_dependent = 'not_affected' in states and bool(states & {'affected','potentially_affected'})
    state = 'unknown' if conflict else 'potentially_affected' if scope_dependent else 'affected' if 'affected' in states else 'potentially_affected' if 'potentially_affected' in states else 'unknown' if 'unknown' in states or not states else 'not_affected'
    return {'assertions':assertions,'applicability':state,'conflicting':conflict,
            'scope_dependent':scope_dependent,'incomplete':bool(hints) or any(r['incomplete'] for r in assessments),'scope_assessments':assessments,
            'discovery_hint_count':len(hints),'applicability_scope':'precise source-bound identities only; unresolved hints are preserved separately'}


def _signature(row: dict[str, Any]) -> str:
    evidence = {k:row.get(k) for k in ['source_id','snapshot_id','vendor','product','ecosystem','coordinate','purl','version_scheme','conditions','applicability']}
    return hashlib.sha256(json.dumps(evidence,sort_keys=True,default=str).encode()).hexdigest()


def product_candidates(projection: Path, structured: Path, product: str, *, version: str | None = None, ecosystem: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Rank identities before the500-CVE evaluation cap; evaluate bound source rows."""
    from ..normalize.applicability import evaluate_affected_entry
    terms = _terms(product) or _words(product)
    if not terms:
        return _product_result(product,version,ecosystem,[],{},False,500)
    expression = 'identity : ('+' AND '.join('"'+t+'"' for t in terms)+')'
    ranks: dict[str,int] = {}; pool: set[str] = set(); exhausted = False
    with _open(projection) as db:
        values = list(dict.fromkeys([product,product.casefold(),product.title(),product.upper(),product.split()[-1].casefold()]))
        # Exact product lookups use the existing product index, independently of FTS rank.
        rows = list(db.execute('SELECT DISTINCT cve_id FROM identities WHERE product IN (SELECT value FROM json_each(?)) LIMIT 10001',(json.dumps(values),)))
        exhausted = len(rows)>10000
        pool.update(r[0] for r in rows[:10000])
        started=time.perf_counter();db.set_progress_handler(lambda:int(time.perf_counter()-started>.080),1000)
        try:
            for rank,r in enumerate(db.execute('SELECT rowid FROM discovery WHERE discovery MATCH ? ORDER BY rank LIMIT 1000',(expression,)),1):
                cve=db.execute('SELECT cve_id FROM search_docs WHERE id=?',(r[0],)).fetchone()[0]
                ranks.setdefault(cve,rank);pool.add(cve)
        except sqlite3.OperationalError as exc:
            if 'interrupt' not in str(exc).lower():raise
            exhausted=True
        finally:db.set_progress_handler(None,0)
        identities: dict[str,list[dict[str,Any]]] = defaultdict(list)
        sparse_assertions: dict[str,set[str]] = defaultdict(set)
        ids=list(pool)
        for i in range(0,len(ids),200):
            for row in db.execute('SELECT * FROM identities WHERE cve_id IN (SELECT value FROM json_each(?))',(json.dumps(ids[i:i+200]),)):
                item=dict(row);strength,kind=identity_strength(product,item,ecosystem)
                if not any(item.get(k) for k in ('vendor','product','coordinate','purl')):
                    sparse_assertions[item['cve_id']].add(item['assertion_id'])
                if strength:
                    item.update(identity_strength=strength,identity_match=kind);identities[item['cve_id']].append(item)
    ranked=sorted(identities,key=lambda c:(-max(x['identity_strength'] for x in identities[c]),ranks.get(c,10001),c))
    selected=ranked[:500];truncated=exhausted or len(ranked)>500
    groups={};matches=[]
    with _open(structured) as db:
        for cve in selected:
            assertions=[];seen=set()
            aids={x['assertion_id'] for x in identities[cve]} | sparse_assertions[cve]
            for aid in aids:
                for row in db.execute("SELECT f.*,a.status assertion_status,s.source_id,s.revision,s.id snapshot_id FROM affected f JOIN cve_assertions a ON a.id=f.assertion_id JOIN snapshots s ON s.id=a.snapshot_id WHERE a.id=? AND s.active=1 AND s.status='ready'",(aid,)):
                    data=dict(row);identity=affected_identity(data);strength,kind=identity_strength(product,identity,ecosystem)
                    if not strength:continue
                    # The row's coordinate/PURL comes only from its own raw evidence.
                    verdict=evaluate_affected_entry(data,version) if version and data['assertion_status'] not in {'REJECTED','WITHDRAWN'} else 'unknown'
                    if strength<3:verdict='unknown'
                    item={'record_type':'cve_affected','cve_id':cve,'source_id':data['source_id'],'snapshot_id':data['snapshot_id'],'revision':data['revision'],**identity,'version_queried':version,'version_scheme':data['version_scheme'],'applicability':verdict,'conditions':json.loads(data['raw_json']),'assertion_id':aid,'identity_strength':strength,'identity_match':kind,'references':[],'route':'projection'}
                    key=_signature(item)
                    if key not in seen:assertions.append(item);seen.add(key)
            if assertions:
                group=aggregate_assertions(assertions);group['identity_strength']=max(a['identity_strength'] for a in assertions);group['lexical_rank']=ranks.get(cve);groups[cve]=group
                matches.append({**max(assertions,key=lambda a:a['identity_strength']),'applicability':group['applicability']})
    # Identity stays primary; uncertain applicability never removes a relevant CVE.
    quality={'affected':.75,'potentially_affected':.5,'unknown':0,'not_affected':-.25}
    for item in matches:
        item['score']=100*item['identity_strength']+10/(5+(ranks.get(item['cve_id']) or 10000))+quality[item['applicability']]
    matches.sort(key=lambda x:(-x['score'],x['cve_id']))
    if trace_enabled():
        record({'route':'projection_product','product':product,'version':version,'ecosystem':ecosystem,'expression':expression,
                'lexical_candidates':list(ranks),'identity_matches':[{'cve_id':c,'strength':max(x['identity_strength'] for x in identities[c]),'fts_rank':ranks.get(c)} for c in ranked],
                'post_500_cap':selected,'post_applicability':[{'cve_id':x['cve_id'],'applicability':x['applicability'],'score':x['score']} for x in matches],
                'final':[x['cve_id'] for x in matches[:limit]],'truncated':truncated or len(matches)>limit})
    truncated |= len(matches)>limit;matches=matches[:limit];groups={x['cve_id']:groups[x['cve_id']] for x in matches}
    return _product_result(product,version,ecosystem,matches,groups,truncated,500)


def _product_result(product: str, version: str | None, ecosystem: str | None, matches: list[dict[str,Any]], groups: dict[str,Any], truncated: bool, cap: int) -> dict[str,Any]:
    return {'product':product,'version':version,'cve_filter':None,'ecosystem_filter':ecosystem,'match_count':len(matches),'matches':matches,'cve_groups':groups,'candidate_limit':cap,'candidate_limit_reached':truncated,'identity_ambiguous':len({str(x.get('vendor') or '').casefold() for x in matches})>1,'status_counts':{k:sum(x['applicability']==k for x in matches) for k in ['affected','potentially_affected','unknown','not_affected']},'exposure':'unknown','limitations':['Discovery and applicability are separate; unknown or missing evidence does not prove absence.','Source-bound identities and distinct assertions are retained; truncation is explicit.']}


def merge_product_routes(legacy: dict[str,Any], projection: dict[str,Any], *, product: str, version: str | None, ecosystem: str | None, limit: int) -> dict[str,Any]:
    by_cve: dict[str,list[dict[str,Any]]] = defaultdict(list);ranks={};routes=defaultdict(set)
    version_fallback=bool(version and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.-]+)?',version))
    for name,result in [('legacy',legacy),('projection',projection)]:
        ranks[name]={}
        for rank,row in enumerate(result.get('matches',[]),1):
            cve=row.get('cve_id') or row.get('advisory_id')
            if not cve:continue
            ranks[name].setdefault(cve,rank);routes[cve].add(name)
            underlying=result.get('cve_groups',{}).get(cve,{}).get('assertions',[row])
            for a in underlying:
                item=dict(a);identity=affected_identity(item)
                # Legacy package advisories own their package_name identity directly.
                if item.get('record_type')=='package_advisory':identity['coordinate']=str(item.get('product') or '')
                strength,kind=identity_strength(product,identity,ecosystem)
                if not strength:continue
                item.update(identity_strength=strength,identity_match=kind,route=name)
                if strength<3:item['applicability']='unknown'
                by_cve[cve].append(item)
    # Decide whether the established route is unresolved after scope-aware
    # aggregation, rather than mistaking one negative alternative for a verdict.
    legacy_groups=[[a for a in items if a['route']=='legacy'] for items in by_cve.values()]
    version_fallback=version_fallback and all(aggregate_assertions(items)['applicability']=='unknown' for items in legacy_groups if items)
    groups={};matches=[]
    for cve,items in by_cve.items():
        unique={_signature(x):x for x in items};items=list(unique.values());group=aggregate_assertions(items)
        strength=max(x['identity_strength'] for x in items)
        # Preserve the precise structured route among equal-strength identities.
        # Stronger projected identities can still outrank weaker legacy hints.
        if cve in ranks['legacy']:
            route_score=50-ranks['legacy'][cve]/2
            route_score+=.001/(5+ranks['projection'][cve]) if cve in ranks['projection'] else 0
        else:
            route_score=24/(5+ranks['projection'][cve])
        app={'affected':.75,'potentially_affected':.5,'unknown':0,'not_affected':-.25}[group['applicability']]
        version_quality=0
        if not group['conflicting']:
            if group['applicability'] in {'affected','potentially_affected'}:version_quality=2
            elif any(a['identity_strength']>=3 and a['applicability']=='not_affected' for a in items):version_quality=1
        # If the established route has no interpreted version evidence, prefer
        # qualified source range evidence over equally strong unresolved hints.
        # It changes ranking only, never the group's applicability conclusion.
        score=strength*1000+route_score+(100*version_quality if version_fallback else 0)+.0001*app
        representative=max(items,key=lambda x:x['identity_strength']);matches.append({**representative,'applicability':group['applicability'],'score':score,'routes':sorted(routes[cve])})
        groups[cve]={**group,'identity_strength':strength,'score':score,'routes':sorted(routes[cve]),'version_evidence_quality':version_quality,'version_evidence_fallback':version_fallback}
    matches.sort(key=lambda x:(-x['score'],x.get('cve_id') or x.get('advisory_id','')))
    if trace_enabled():
        record({'route':'merged_product','product':product,'version':version,'legacy_ids':list(ranks['legacy']),'projection_ids':list(ranks['projection']),
                'unique_legacy':sorted(set(ranks['legacy'])-set(ranks['projection'])),'unique_projection':sorted(set(ranks['projection'])-set(ranks['legacy'])),
                'final':[{'cve_id':x.get('cve_id'),'score':x['score'],'strength':x['identity_strength'],'applicability':x['applicability'],'routes':x['routes']} for x in matches[:limit]]})
    truncated=bool(legacy.get('candidate_limit_reached') or projection.get('candidate_limit_reached') or len(matches)>limit)
    matches=matches[:limit];selected={x.get('cve_id') or x.get('advisory_id') for x in matches};groups={c:g for c,g in groups.items() if c in selected}
    return _product_result(product,version,ecosystem,matches,groups,truncated,500)
