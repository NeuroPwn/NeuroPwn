"""Thin native Intelligence delegation with a stable legacy team projection."""
from __future__ import annotations
import atexit,json,re,threading,time
from dataclasses import asdict
from typing import Any
from ._runtime import RuntimeSettings,RuntimeUnavailable
from .cve_db import resolve_assets,resolve_db_path
from .contracts import TOOL_NAME,STRICT_RESULT_CAP,validate_tool_call,ToolCallValidationError

class RagEngine:
    """Keep all seven native functions; expose only cve_rag_search over MCP."""
    def __init__(self,settings:RuntimeSettings):
        from intelligence.service import PersistentIntelligenceService,ServiceConfig
        from intelligence.mcp import ReadOnlyMCPServer
        self.settings=settings;self.assets=resolve_assets(settings)
        self.service=PersistentIntelligenceService(ServiceConfig(root=settings.root,generation=settings.generation,startup_timeout_seconds=settings.startup_timeout_seconds))
        self._native=ReadOnlyMCPServer(self.service);self._local=threading.local()
    def start(self):self.service.start();return self
    def close(self):return self.service.shutdown()
    def call_internal(self,name:str,args:dict[str,Any])->dict[str,Any]:
        self.start()
        trace=getattr(self._local,'calls',None)
        if trace is not None:trace.append({'name':name,'arguments':args})
        return self._native.call_tool(name,args)
    def query(self,text,**kwargs):return self.call_internal('intelligence_query',{'text':text,**kwargs})
    def cve_lookup(self,cve_id,**kwargs):return self.call_internal('intelligence_cve_lookup',{'cve_id':cve_id,**kwargs})
    def product_evidence(self,product,**kwargs):return self.call_internal('intelligence_product_evidence',{'product':product,**kwargs})
    def related_evidence(self,identifier,**kwargs):return self.call_internal('intelligence_related_evidence',{'identifier':identifier,**kwargs})
    def resolve_citation(self,evidence):return self.call_internal('intelligence_resolve_citation',{'evidence':evidence})
    def source_coverage(self):return self.call_internal('intelligence_source_coverage',{})
    def health(self):return self.call_internal('intelligence_health',{})
    def search(self,args:dict[str,Any])->dict[str,Any]:
        """Orchestrate existing functions; never implement ranking/version matching."""
        cap=min(args['max_results'],STRICT_RESULT_CAP);q=args['query'];version=args['version'];technology=args['technology'];notes=[];self._local.calls=[]
        exact=re.fullmatch(r'CVE-\d{4}-\d{4,7}',q,re.I)
        query_payload={};product={};records=[];ids=[]
        def lookup(identifier):
            payload=self.cve_lookup(identifier)
            notes.append('Native CVE lookup qualification: '+json.dumps({k:payload.get(k) for k in ('status','evidence_state','exposure','limitations','scope')},ensure_ascii=False,separators=(',',':')))
            return payload.get('vulnerability')
        if exact:
            record=lookup(q.upper())
            if record:records.append(record)
            if version:product=self.product_evidence(technology,version=version,cve_id=q.upper())
        else:
            # Forward the team's normalized query VERBATIM, without planners,
            # prefixes, experimental fields, or altered native retrieval config.
            query_payload=self.query(q,top_k=cap)
            product=self.product_evidence(technology,**({'version':version} if version else {}))
            product_ids=list(dict.fromkeys(m['cve_id'] for m in product.get('matches',[]) if m.get('cve_id')))
            discovered=[c.get('cve_id') for c in (query_payload.get('vulnerability') or {}).get('discovery',{}).get('candidates',[]) if c.get('cve_id')]
            ids=[i for i in discovered if i in product_ids] if discovered else product_ids
            if discovered and not ids:notes.append('Query-discovered candidates did not overlap the requested product evidence; no unrelated CVE was substituted.')
            for ident in ids[:cap]:
                rec=lookup(ident)
                if rec:records.append(rec)
        matches=product.get('matches',[]);rows=[];provenance=[]
        for record in records:
            if str(record.get('status','')).upper() in {'REJECTED','WITHDRAWN'}:
                notes.append('Record is not active vulnerability evidence: '+json.dumps({'cve_id':record['id'],'status':record['status'],'assertions':[{k:a.get(k) for k in ('source_id','revision','snapshot_id','raw_record_hash','snapshot_hash')} for a in record.get('assertions',[])]},ensure_ascii=False,separators=(',',':')))
                continue
            selected=[m for m in matches if m.get('cve_id')==record['id']]
            statuses={m.get('applicability') for m in selected}
            if not version:vm=None
            elif statuses=={'affected'} and product.get('candidate_limit_reached') is False and not product.get('identity_ambiguous',False):vm=True
            elif statuses=={'not_affected'} and product.get('candidate_limit_reached') is False and not product.get('identity_ambiguous',False):vm=False
            else:vm='unverified'
            # Normal product search preserves the legacy no-not_affected-row rule.
            # Direct CVE requests keep the record and explicit false qualifier.
            if vm is False and not exact:continue
            row,detail=_project_record(record,technology,selected,vm)
            rows.append(row);provenance.append(detail)
        rows=rows[:cap];provenance=provenance[:cap]
        evidence=query_payload.get('evidence',[])[:cap]
        for ev in evidence:
            if not self.resolve_citation(ev).get('valid'):raise RuntimeUnavailable('Native citation validation failed; no unverified citation is returned')
        if query_payload:
            notes.append('Native query qualification: '+json.dumps({k:query_payload.get(k) for k in ('status','evidence_state','exposure','limitations','routing','sufficiency','scope')},ensure_ascii=False,separators=(',',':')))
        if evidence:notes.append('Native knowledge evidence (human-readable only under this legacy contract): '+json.dumps(evidence,ensure_ascii=False,separators=(',',':')))
        if provenance:notes.append('CVE source provenance and projection limitations: '+json.dumps(provenance,ensure_ascii=False,separators=(',',':')))
        if args['dynamic_context']:notes.append('dynamic_context retained in metadata. Native defaults offer no compatible rank-only booster parameter; it is not applied as a filter or ranking override.')
        if args['include_exploits']:notes.append('No compatible structured exploit-row channel is provided by this native runtime; exploits=[] rather than synthesized PoCs. Original native knowledge/graph/source capabilities remain available internally.')
        notes.append('Applicability and target exposure are distinct; target exposure remains unknown. Record/source matches are not vulnerability confirmation.')
        if product.get('candidate_limit_reached'):notes.append('Native product evidence is bounded/truncated; absence is not proof of non-applicability.')
        return {'vulnerabilities':rows,'evidence':evidence,'provenance':provenance,'notes':notes,'native_calls':list(self._local.calls),'product_evidence':product,'query_response':query_payload}

def _project_record(record,technology,matches,vm):
    """Project recorded values only. No CVSS/severity/version invention."""
    assertions=record.get('assertions',[])
    # Stable source projection, not a maximum-score or severity aggregation.
    ordered=sorted(assertions,key=lambda a:(a.get('source_id')!='nvd',a.get('source_id')!='cve',a.get('source_id',''),a.get('id','')))
    chosen=next((a for a in ordered if a.get('description')),ordered[0] if ordered else {})
    metric_source=next((a for a in ordered if a.get('metrics')),{});metric=(metric_source.get('metrics') or [{}])[0]
    cwes=list(dict.fromkeys(c for a in ordered for c in a.get('weaknesses',[])))
    refs=list(dict.fromkeys(u for a in ordered for u in a.get('references',[]) if isinstance(u,str)))
    affected=[a for source in ordered for a in source.get('affected',[])];expressions=list(dict.fromkeys(str(a['version_expression']) for a in affected if a.get('version_expression')))
    score=metric.get('score')
    if score is not None and (isinstance(score,bool) or not isinstance(score,(int,float))):score=None
    products=list(dict.fromkeys(str(a['product']) for a in (matches or affected) if a.get('product')))
    row={'cve_id':record['id'],'title':record['id'],'description':chosen.get('description') or '', 'cvss_score':score,'cvss_vector':metric.get('vector') or '', 'severity':'UNKNOWN','cwe_id':cwes[0] if cwes else '', 'affected_product':' ; '.join(products),'affected_versions':' ; '.join(expressions),'fixed_version':'','published_date':record.get('published_at') or '', 'references':refs,'version_match':vm}
    detail={'cve_id':record['id'],'status':record.get('status'),'selected_description_assertion':chosen.get('id'),'metric_source':metric_source.get('source_id'),'selected_metric':metric or None,'all_assertion_metrics':[{k:a.get(k) for k in ('id','source_id','revision','metrics')} for a in ordered],'assertions':[{k:a.get(k) for k in ('id','source_id','snapshot_id','revision','raw_record_hash','snapshot_hash')} for a in ordered],'qualified_product_evidence':matches,'projection_notes':['title is the stored CVE identifier; severity is UNKNOWN because no severity label is recorded in the native metric projection','fixed_version is empty rather than inferred from an excluded bound','affected_product contains only recorded product names, not an unverified requested technology','affected_versions is a source-expression projection across assertions; read qualified conditions before inferring applicability','all source scores/weaknesses/conditions remain available in native records; the legacy row is a limited projection'],'kev':record.get('kev'),'epss':record.get('epss'),'limitations':record.get('limitations',[])}
    return row,detail

_engines={};_lock=threading.Lock()
def get_engine(config_path=None)->RagEngine:
    settings=RuntimeSettings.from_file(config_path)
    with _lock:
        engine=_engines.get(settings)
        if engine is None:engine=RagEngine(settings);_engines[settings]=engine
    return engine
def close_engines():
    with _lock:
        engines=list(_engines.values());_engines.clear()
    for engine in engines:engine.close()
atexit.register(close_engines)

def execute_tool_call(tool_call,db_path=None,*,engine:RagEngine|None=None):
    start=time.perf_counter()
    try:call=validate_tool_call(tool_call)
    except ToolCallValidationError as exc:return {'tool':TOOL_NAME,'status':'error','error':'invalid tool_call: '+str(exc),'result':{},'meta':{}}
    args=call['arguments'];signature=f"{TOOL_NAME}(technology={args['technology']!r}, version={args['version']!r})"
    try:
        engine=engine or get_engine();db=resolve_db_path(db_path,settings=engine.settings)
        result=engine.search(args)
    except Exception as exc:return {'tool':TOOL_NAME,'status':'error','error':'native RAG unavailable: '+str(exc),'result':{},'meta':{'request_signature':signature}}
    if args['version']:mode='exact';message='Version supplied; qualification is source-dependent. Inspect each version_match flag; unverified is not an affected verdict.'
    elif re.fullmatch(r'CVE-\d{4}-\d{4,7}',args['query'],re.I):mode='cve_lookup';message='Direct CVE-ID lookup. Version fingerprinting not required for the record lookup.'
    else:mode='broad';message='Broad search. ACTION REQUIRED: Request Recon Agent to fingerprint exact version for precise targeting.'
    message+=' '+' '.join(result['notes'])
    return {'tool':TOOL_NAME,'status':'success' if result['vulnerabilities'] else 'no_data','result':{'vulnerabilities':result['vulnerabilities'],'exploits':[]},'meta':{'request_signature':signature,'query':args['query'],'fts_query':'','version_filter':args['version'] or None,'dynamic_context':args['dynamic_context'],'latency_ms':round((time.perf_counter()-start)*1000,2),'total_vulnerabilities':len(result['vulnerabilities']),'total_exploits':0,'engine':'native-intelligence:sqlite-fts5-faiss-bge','db':str(db),'search_mode':mode,'meta_message':message,'result_limit':STRICT_RESULT_CAP}}
