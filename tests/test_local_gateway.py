import sqlite3
import pytest
from core.orchestrator import ToolContext, ToolGateway
from memory.db_manager import DatabaseManager
from memory.rag.neuropwn_local_gateway import LocalRagGateway

@pytest.fixture
def setup(tmp_path):
    p=tmp_path/'findings.db';DatabaseManager(p).initialize()
    return LocalRagGateway(target='synthetic.invalid',findings_db=p),p

def context(agent='operator',checked=False):
    return ToolContext(agent_name=agent,state_checked=checked,allowed_tools=tuple(LocalRagGateway.TOOLS))

def count(p):
    with sqlite3.connect(p) as c:return c.execute('SELECT count(*) FROM executed_actions').fetchone()[0]

def test_subclass_and_state_gate(setup):
    g,p=setup;ctx=context();assert isinstance(g,ToolGateway)
    assert 'state check' in g.execute('cve_rag_search',{'technology':'Apache','query':'CVE-2021-41773'},ctx)['errors'][0]
    assert count(p)==0
    assert g.execute('query_findings_db',{'target':g.target},ctx)['status']=='success' and ctx.state_checked

@pytest.mark.parametrize('kind',['wrong_target','role','disabled','invalid','no_remote','cross_lead'])
def test_refusals_no_execution(setup,monkeypatch,kind):
    g,p=setup;ctx=context(checked=True);tool='cve_rag_search';args={'technology':'Apache','query':'CVE-2021-41773'}
    if kind=='wrong_target':tool='query_findings_db';args={'target':'foreign.invalid'}
    if kind=='role':tool='query_findings_db';args={'target':g.target};ctx=context('cve_rag_agent')
    if kind=='disabled':tool='run_nmap';args={}
    if kind=='invalid':args={}
    if kind=='no_remote':monkeypatch.delenv('RAG_MODE',raising=False)
    if kind=='cross_lead':tool='update_lead_status';args={'lead_id':'absent','new_status':'reported'}
    assert g.execute(tool,args,ctx)['status']=='error';assert count(p)==0

def test_transport_failure_not_executed(setup,monkeypatch):
    g,p=setup;monkeypatch.setenv('RAG_MODE','remote');monkeypatch.delenv('RAG_API_URL',raising=False)
    assert g.execute('cve_rag_search',{'technology':'Apache','query':'CVE-2021-41773'},context(checked=True))['status']=='error'
    assert count(p)==0

def test_no_implicit_init(tmp_path):
    p=tmp_path/'absent.db'
    with pytest.raises(Exception):LocalRagGateway(target='synthetic.invalid',findings_db=p)
    assert not p.exists()

def test_scoped_durable_lead(setup):
    g,p=setup;lead={'target':g.target,'title':'synthetic review fixture','priority':'low','suggested_agent':'verifier_agent'}
    ids=g.ingest_leads(source_agent='recon_agent',leads=[lead]);ctx=context()
    assert g.execute('query_findings_db',{'target':g.target},ctx)['status']=='success'
    assert g.execute('update_lead_status',{'lead_id':ids[0],'new_status':'investigating'},ctx)['status']=='success'
    fresh=LocalRagGateway(target=g.target,findings_db=p)
    assert fresh.execute('get_leads',{'target':g.target},context())['leads'][0]['status']=='investigating'
    other=LocalRagGateway(target='foreign.invalid',findings_db=p)
    assert other.execute('update_lead_status',{'lead_id':ids[0],'new_status':'reported'},context(checked=True))['status']=='error'
