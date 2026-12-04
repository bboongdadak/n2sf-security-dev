from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
import asyncio
from functools import wraps

def async_test(func):
    @wraps(func)
    def run(*args, **kwargs):
        return asyncio.run(func(*args, **kwargs))
    return run

from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.models import (
    AnalysisMetadata, AnalysisResult, AnalysisStatus, StatementOrigin, StatementPolarity, StatementCertainty, Entity, EntityMention, EntityReference, InputContext,
    InputData, InputDirection, LiteralValue, ScopeKey, SourceSpan, Statement,
)
from security_engine.synthetic_delivery.config import DESTINATION_ID, load_policy
from security_engine.synthetic_delivery.graph_review import review_graph
from security_engine.synthetic_delivery.ledger import PriorDelivery

FIX = Path(__file__).resolve().parents[1] / 'policies' / 'synthetic-delivery'
POL = load_policy(FIX/'mask-policy.json')
CLASS = load_classification_policy(FIX/'mask-classification.json')
TEXT = {a.rule_id:a.text for a in CLASS.public_approvals}
SCOPE = POL.registrations[0].new_scope(POL.organization_id)
NOW = datetime.now(UTC)


def fixture(source, source_id, *, missing=False, negative=False):
    names = {'graph-operator': [('해오름부서','department'),('달무리정보시스템','information_system')],
             'graph-schedule': [('달무리정보시스템','information_system')]}.get(source_id, [])
    entities, mentions = [], []
    for name, kind in names:
        start = source.text.index(name)
        mention = EntityMention(mention_id=uuid4(),entity_type=kind,source_span=SourceSpan(input_id=source.input_id,start=start,end=start+len(name)))
        mentions.append(mention)
        entities.append(Entity(entity_id=uuid4(),entity_type=kind,mention_ids=(mention.mention_id,)))
    statements = []
    if names and not missing:
        statements.append(Statement(statement_id=uuid4(),subject=EntityReference(entity_id=entities[0].entity_id),
            predicate='operates' if source_id=='graph-operator' else 'scheduled_for',
            object=EntityReference(entity_id=entities[1].entity_id) if source_id=='graph-operator' else LiteralValue.model_validate_json('{"datatype":"string","value":"2034-08-19"}'),
            origin=StatementOrigin.EXTRACTED,polarity=StatementPolarity.NEGATIVE if negative else StatementPolarity.POSITIVE,certainty=StatementCertainty.CERTAIN,is_hypothetical=False,
            source_spans=(SourceSpan(input_id=source.input_id,start=0,end=len(source.text)),)))
    # Strict schemas: enum fields must use the enum or JSON parsing.
    return AnalysisResult(input=source,metadata=AnalysisMetadata(analysis_id=uuid4(),analyzer='fixture'),
        status=AnalysisStatus.SUCCESS,entities=tuple(entities),mentions=tuple(mentions),statements=tuple(statements))


def body(source_id, **kwargs):
    source=InputData(input_id=uuid4(),text=TEXT[source_id],context=InputContext(request_id=uuid4(),direction=InputDirection.INPUT,
        organization_id=SCOPE.organization_id,principal_id=SCOPE.principal_id,session_id=SCOPE.session_id,destination_id=DESTINATION_ID,received_at=NOW))
    return fixture(source,source_id,**kwargs)


def prior(source_id, **kwargs):
    r=body(source_id,**kwargs)
    return PriorDelivery(str(uuid4()),source_id,str(r.metadata.analysis_id),r,NOW)


def test_first_clear():
    r=review_graph(POL.graph,SCOPE,'graph-operator',body('graph-operator'),[],NOW)
    assert r.status=='clear',r


def test_combination_blocks():
    h=prior('graph-operator')
    r=review_graph(POL.graph,SCOPE,'graph-schedule',body('graph-schedule'),[h],NOW)
    assert r.status=='block' and r.matches==(h,) and r.predicates==('operating_schedule',),r


def test_reverse_blocks():
    h=prior('graph-schedule')
    r=review_graph(POL.graph,SCOPE,'graph-operator',body('graph-operator'),[h],NOW)
    assert r.status=='block',r


def test_missing_claim_holds():
    assert review_graph(POL.graph,SCOPE,'graph-schedule',body('graph-schedule',missing=True),[],NOW).status=='hold'


def test_negative_holds():
    assert review_graph(POL.graph,SCOPE,'graph-schedule',body('graph-schedule',negative=True),[],NOW).status=='hold'


def test_unattested_identity_not_confirmed():
    policy=POL.graph.model_copy(update={'identities':()})
    r=review_graph(policy,SCOPE,'graph-schedule',body('graph-schedule'),[prior('graph-operator')],NOW)
    assert r.status=='hold',r


def test_old_public_control():
    r=review_graph(POL.graph,SCOPE,'exhibit-map',body('exhibit-map'),[],NOW)
    assert r.status=='clear',r


def test_wrong_scope_holds():
    r=review_graph(POL.graph,POL.registrations[0].new_scope(POL.organization_id),'graph-schedule',body('graph-schedule'),[],NOW)
    assert r.status=='hold',r


@pytest.fixture
def service(tmp_path, request):
    from security_engine.storage.admin import AdminStore
    from security_engine.synthetic_delivery.service import SyntheticDelivery
    import json
    import httpx
    from security_engine.core.extraction import InformationAnalyzer
    from security_engine.core.llm import OllamaClient, OllamaSettings

    variant = getattr(request, "param", "attribute")

    def model(request):
        if request.method=='GET':
            return httpx.Response(200,json={'version':'0.40.19'})
        incoming=json.loads(request.content)
        source=json.loads(incoming['messages'][-1]['content'])['source']
        data={'entities':[],'attributes':[],'relations':[]}
        common={'evidence':source,'polarity':'positive','certainty':'certain','is_hypothetical':False}
        if source==TEXT['graph-operator']:
            data['entities']=[{'name':'해오름부서','type':'department'},{'name':'달무리정보시스템','type':'information_system'}]
            data['relations']=[{'subject':'해오름부서','predicate':'operates','object':'달무리정보시스템',**common}]
        elif source==TEXT['graph-schedule']:
            data['entities']=[{'name':'달무리정보시스템','type':'information_system'}]
            if variant == 'attribute':
                data['attributes']=[{'subject':'달무리정보시스템','predicate':'scheduled_for','value':'2034년 8월 19일',**common}]
            else:
                relation={'subject':'달무리정보시스템','predicate':'scheduled_for','object':'2034년 8월 19일',**common}
                if variant == 'wrong_value':
                    relation['object']='2034년 8월 20일'
                elif variant == 'wrong_quote':
                    relation['evidence']='달무리정보시스템의 일정은 2034년 8월 20일이다.'
                elif variant == 'wrong_state':
                    relation['polarity']='negative'
                elif variant == 'wrong_offset':
                    relation['start']=1
                elif variant == 'missing_subject':
                    data['entities']=[]
                elif variant == 'mislabeled_literal':
                    relation['predicate']='operates'
                elif variant == 'object_conflict':
                    data['entities'].append({'name':'2034년 8월 19일','type':'information_system'})
                data['relations']=[relation]

        elif source==TEXT['graph-university-operator']:
            data['entities']=[{'name':'대구대학교','type':'organization'},{'name':'보안정보시스템','type':'information_system'}]
            data['relations']=[{'subject':'대구대학교','predicate':'operates','object':'보안정보시스템',**common}]
        elif source==TEXT['graph-university-schedule']:
            data['entities']=[{'name':'보안정보시스템','type':'information_system'}]
            if variant == 'literal_relation':
                data['relations']=[{'subject':'보안정보시스템','predicate':'scheduled_for','object':'2026년 12월 5일',**common}]
            else:
                data['attributes']=[{'subject':'보안정보시스템','predicate':'scheduled_for','value':'2026년 12월 5일',**common}]
        elif source=='공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.':
            data['entities']=[{'name':'솔잎장치','type':'device'}]
            data['attributes']=[{'subject':'솔잎장치','predicate':'ip_address','value':'192.0.2.73',**common,'evidence':'솔잎장치의 IP 주소는 192.0.2.73이다.'}]
        return httpx.Response(200,json={'model':incoming['model'],'done':True,'done_reason':'stop','message':{'role':'assistant','content':json.dumps(data,ensure_ascii=False)}})

    async def analyze(source):
        async with OllamaClient(OllamaSettings(),transport=httpx.MockTransport(model)) as client:
            return await InformationAnalyzer(client).analyze(source)

    store=AdminStore(f'sqlite:///{tmp_path / "audit.sqlite3"}',create_schema=True,classification_policy=CLASS)
    delivery=SyntheticDelivery(store,POL,CLASS,{'publisher':'a'*64,'observer':'b'*64},analyze,decision_port=18080)
    yield delivery
    store.close()


async def submit(service,text,*,send=True):
    import httpx
    from schemas.decisions import DecisionRequest
    from security_engine.synthetic_delivery.protocol import DESTINATION, SERVICE_HEADER, TICKET_HEADER, REQUEST_HEADER, Chat
    from security_engine.storage.admin import admin_request_id
    from security_engine.synthetic_delivery.team_review import render_team_demo
    rid=uuid4().hex
    conversation=POL.registrations[0].conversation_id
    request=DecisionRequest(request_id=rid,prompt=text,destination=DESTINATION,conversation_id=conversation)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.decision,client=('127.0.0.1',12345)),base_url='http://127.0.0.1:18080') as c:
        resp=await c.post('/decisions',json=request.model_dump(),headers={SERVICE_HEADER:'a'*64})
    assert resp.status_code==200,resp.text
    payload=resp.json()
    if payload['action'] in ('ALLOW','MASK') and send:
        assert TICKET_HEADER in resp.headers
        body=Chat(prompt=payload.get('masked_prompt',text),conversation_id=conversation).wire()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.receiver,client=('127.0.0.1',12345))) as c:
            req=httpx.Request('POST',DESTINATION,content=body,headers={'Content-Type':'application/json',TICKET_HEADER:resp.headers[TICKET_HEADER],REQUEST_HEADER:rid})
            received=await c.send(req)
        assert received.status_code==200,received.text
    else:
        assert TICKET_HEADER not in resp.headers
    from security_engine.api.admin import create_app
    admin = create_app(str(service.store.engine.url), 'c'*64, classification_policy=service.classification,
                       render_detail=lambda detail: render_team_demo(detail,service))
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=admin),base_url='http://127.0.0.1:28879') as c:
            view=await c.get(f'/api/console/requests/{admin_request_id(rid)}')
        assert view.status_code==200,view.text
        return payload,view.json()
    finally:
        admin.state.store.close()


@async_test
async def test_asgi_combination(service):
    first, a=await submit(service,TEXT['graph-operator'])
    assert first['action']=='ALLOW',first
    assert a['demo_message']['delivery']=='confirmed' and len(a['analyses'])==1
    second,b=await submit(service,TEXT['graph-schedule'])
    assert second['action']=='BLOCK',second
    assert b['graph_review']['rule_predicates']==['operating_schedule']
    assert b['graph_review']['matched_history_count']==1
    assert b['demo_message']['delivery']=='not_forwarded' and b['analyses']==[]
    assert b['demo_message']['request_text']==TEXT['graph-schedule']
    assert b['demo_message']['forwarded_text'] is None
    assert len(service.ledger.accepted(service.scopes['publisher'].scope))==1


@async_test
async def test_asgi_old_pair(service):
    a,_=await submit(service,TEXT['exhibit-map'])
    b,d=await submit(service,TEXT['exhibit-hours'])
    assert a['action']=='ALLOW' and b['action']=='BLOCK'
    assert d['demo_message']['delivery']=='not_forwarded'
    assert d['demo_message']['request_text']==TEXT['exhibit-hours']
    assert d['demo_message']['forwarded_text'] is None


@async_test
async def test_asgi_mask(service):
    raw='공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.'
    a,d=await submit(service,raw)
    assert a['action']=='MASK',a
    assert d['demo_message']['delivery']=='confirmed'
    assert d['demo_message']['forwarded_text']==TEXT['redacted-notice']
    assert len(d['analyses'])==1 and d['analyses'][0]['variant']=='masked'
    assert raw not in str(d)


@async_test
async def test_asgi_unknown_and_secret(service):
    a,d=await submit(service,'승인되지 않은 문장입니다.')
    assert a['action']=='HOLD' and not d['analyses']
    assert d['demo_message']['request_text'] is None
    a,d=await submit(service,'-----BEGIN PRIVATE KEY-----')
    assert a['action']=='BLOCK' and not d['analyses']
    assert d['demo_message']['request_text'] is None
    assert all(not r['combination_risk'] for r in service.store.console_rows(None))


def test_conflicting_registry_identity_holds():
    bindings = tuple(
        entry.model_copy(update={'registry_id': 'different-asset'})
        if entry.source_id == 'graph-schedule' else entry
        for entry in POL.graph.identities
    )
    policy = POL.graph.model_copy(update={'identities': bindings})
    r = review_graph(policy, SCOPE, 'graph-schedule', body('graph-schedule'),
                     [prior('graph-operator')], NOW)
    assert r.status == 'hold', r


def test_missing_receipt_analysis_holds():
    h = PriorDelivery(str(uuid4()), 'graph-operator', str(uuid4()))
    assert review_graph(POL.graph,SCOPE,'graph-schedule',body('graph-schedule'),[h],NOW).status=='hold'


@async_test
async def test_asgi_reverse(service):
    a,_ = await submit(service,TEXT['graph-schedule'])
    b,d = await submit(service,TEXT['graph-operator'])
    assert a['action']=='ALLOW' and b['action']=='BLOCK'
    assert d['graph_review']['matched_history_count']==1
    assert d['demo_message']['request_text']==TEXT['graph-operator']
    assert d['demo_message']['forwarded_text'] is None


@async_test
async def test_asgi_no_history_no_combination(service):
    a,d = await submit(service,TEXT['graph-schedule'])
    assert a['action']=='ALLOW' and d['graph_review']['status']=='clear'
    assert d['graph_review']['matched_history_count']==0


@async_test
async def test_asgi_partial_is_not_forwarded(service):
    original = service.analyze_input
    async def partial(source):
        result = await original(source)
        from security_engine.core.models import AnalysisIssueCode
        return result.model_copy(update={'status':AnalysisStatus.PARTIAL,'issues':(AnalysisIssueCode.INCOMPLETE,)})
    service.analyze_input = partial
    a,d = await submit(service,TEXT['graph-operator'])
    assert a['action']=='HOLD' and d['analyses']==[]
    assert d['demo_message']['delivery']=='not_forwarded'
    assert not service.ledger.accepted(service.scopes['publisher'].scope)


@pytest.mark.parametrize('service', ['literal_relation'], indirect=True)
@async_test
async def test_live_shape_literal_relation_blocks(service):
    first,_=await submit(service,TEXT['graph-operator'])
    second,detail=await submit(service,TEXT['graph-schedule'])
    assert first['action']=='ALLOW'
    assert second['action']=='BLOCK',second
    assert detail['graph_review']['rule_predicates']==['operating_schedule']


@pytest.mark.parametrize('service', ['wrong_value','wrong_quote','wrong_state','wrong_offset','missing_subject','object_conflict'], indirect=True)
@async_test
async def test_unverified_literal_relation_holds(service):
    first,_=await submit(service,TEXT['graph-operator'])
    second,detail=await submit(service,TEXT['graph-schedule'])
    assert first['action']=='ALLOW'
    assert second['action']=='HOLD',second
    assert detail['demo_message']['delivery']=='not_forwarded'


@pytest.mark.parametrize('service', ['mislabeled_literal'], indirect=True)
@async_test
async def test_source_verified_literal_with_relation_predicate_blocks(service):
    # The former "true_relation" negative control actually supplied a valid
    # date, not an entity relation. A unique full-source proof now repairs it.
    first,_=await submit(service,TEXT['graph-operator'])
    second,detail=await submit(service,TEXT['graph-schedule'])
    assert first['action']=='ALLOW'
    assert second['action']=='BLOCK',second
    assert detail['graph_review']['rule_predicates']==['operating_schedule']
    assert detail['demo_message']['forwarded_text'] is None


@pytest.mark.parametrize('service', ['attribute','literal_relation'], indirect=True)
@async_test
async def test_university_combination(service):
    first,a=await submit(service,TEXT['graph-university-operator'])
    assert first['action']=='ALLOW',first
    assert a['demo_message']['delivery']=='confirmed'
    second,b=await submit(service,TEXT['graph-university-schedule'])
    assert second['action']=='BLOCK',second
    assert b['graph_review']['rule_predicates']==['operating_schedule']
    assert b['graph_review']['matched_history_count']==1
    assert b['demo_message']['delivery']=='not_forwarded'
    assert b['demo_message']['request_text']==TEXT['graph-university-schedule']
    assert b['demo_message']['forwarded_text'] is None
    rows = {r['request_id']: r for r in service.store.console_rows(None)}
    assert len(rows) == 2
    assert next(r for r in rows.values() if r['action'] == 'ALLOW')['combination_risk'] is False
    assert next(r for r in rows.values() if r['action'] == 'BLOCK')['combination_risk'] is True


@async_test
async def test_university_schedule_alone(service):
    a,d=await submit(service,TEXT['graph-university-schedule'])
    assert a['action']=='ALLOW',a
    assert d['graph_review']['status']=='clear'


@async_test
async def test_university_other_asset_not_combined(service):
    a,_=await submit(service,TEXT['graph-operator'])
    b,d=await submit(service,TEXT['graph-university-schedule'])
    assert a['action']=='ALLOW' and b['action']=='ALLOW',(a,b)
    assert d['graph_review']['matched_history_count']==0
