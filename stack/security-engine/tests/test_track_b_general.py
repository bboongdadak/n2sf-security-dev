"""Novel synthetic name pairs, negative controls, and real ASGI admission/receipt path.
LLM transport is mocked; these are not model-accuracy measurements.
"""
import json
from uuid import uuid4

import httpx
import pytest

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import InputData
from security_engine.engines.classification import classify
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.graph_review import review_graph
from security_engine.synthetic_delivery.ledger import PriorDelivery
from security_engine.synthetic_delivery.service import SyntheticDelivery
from security_engine.storage.admin import AdminStore
from test_track_b_graph import FIX, NOW, async_test, submit, body
from test_track_b_hybrid import semantic_factory
from security_engine.api.admin_policy import load_classification_policy

POL = load_policy(FIX/'general-policy.json')
CLASS = load_classification_policy(FIX/'general-classification.json')

# Evaluation-only inputs; these names are absent from the runtime policy files.
PAIRS = [
    ('한빛연구원','통합관리시스템',2031,3,12),
    ('푸른연구소','재난대응시스템',2030,9,3),
    ('솔바람공사','시설관리시스템',2032,2,29),
    ('새봄대학교','학사연계시스템',2035,8,21),
    ('은하센터','환경관측시스템',2028,12,10),
    ('가람부서','문서보관시스템',2033,1,8),
]


def samples(row, polite=False):
    actor, asset, year, month, day = row
    ending = '합니다' if polite else '한다'
    copula = '입니다' if polite else '이다'
    # All fixtures use a consonant-ending asset. No policy looks up these names.
    subject = '은' if (ord(actor[-1])-0xAC00)%28 else '는'
    op = f'{actor}{subject} {asset}을 운영{ending}.'
    schedule = f'{asset}의 점검 일정은 {year}년 {month}월 {day}일{copula}.'
    return op, schedule


def mock_candidates(text, row, kind):
    actor, asset, y, m, d = row
    common = {'evidence':text, 'polarity':'positive','certainty':'certain','is_hypothetical':False}
    if kind=='operation':
        return {'entities':[{'name':actor,'type':'department' if actor.endswith('부서') else 'organization'},
                            {'name':asset,'type':'information_system'}], 'attributes':[],
                'relations':[{'subject':actor,'predicate':'operates','object':asset,**common}]}
    return {'entities':[{'name':asset,'type':'information_system'}], 'relations':[],
            'attributes':[{'subject':asset,'predicate':'scheduled_for','value':f'{y}년 {m}월 {d}일',**common}]}


def extractor(candidates):
    def respond(req):
        if req.method=='GET':
            return httpx.Response(200,json={'version':'0.40.19'})
        incoming=json.loads(req.content)
        source=json.loads(incoming['messages'][-1]['content'])['source']
        data=candidates.get(source,{'entities':[],'attributes':[],'relations':[]})
        return httpx.Response(200,json={'model':incoming['model'],'done':True,'done_reason':'stop',
            'message':{'role':'assistant','content':json.dumps(data,ensure_ascii=False)}})
    async def analyze(source):
        async with OllamaClient(OllamaSettings(),transport=httpx.MockTransport(respond)) as client:
            return await InformationAnalyzer(client).analyze(source)
    return analyze


@pytest.fixture
def general_service(tmp_path):
    candidates={}
    for i,row in enumerate(PAIRS):
        for polite in (False,True):
            for text,kind in zip(samples(row,polite),('operation','schedule')):
                candidates[text]=mock_candidates(text,row,kind)
    conflict=('노을연구원',*PAIRS[0][1:])
    text=samples(conflict)[0]
    candidates[text]=mock_candidates(text,conflict,'operation')
    store=AdminStore(f'sqlite:///{tmp_path / "general.sqlite3"}',create_schema=True,classification_policy=CLASS)
    service=SyntheticDelivery(store,POL,CLASS,{'publisher':'a'*64,'observer':'b'*64},extractor(candidates),decision_port=18080)
    yield service
    store.close()


@pytest.mark.parametrize('row',PAIRS)
@pytest.mark.parametrize('reverse',[False,True])
@async_test
async def test_unseen_pair(general_service,row,reverse):
    texts=samples(row,polite=reverse)
    if reverse: texts=texts[::-1]
    first,a=await submit(general_service,texts[0])
    assert first['action']=='ALLOW', (first,a)
    assert a['demo_message']['forwarded_text']==texts[0]
    second,b=await submit(general_service,texts[1])
    assert second['action']=='BLOCK',(second,b)
    assert b['graph_review']['rule_predicates']==['operating_schedule']
    assert b['graph_review']['matched_history_count']==1
    assert b['demo_message']['request_text']==texts[1]
    assert b['demo_message']['forwarded_text'] is None
    assert len(general_service.ledger.accepted(general_service.scopes['publisher'].scope))==1


@async_test
async def test_unseen_hybrid(general_service):
    general_service.semantic_client_factory,calls=semantic_factory()
    a,b=samples(PAIRS[0])
    assert (await submit(general_service,a))[0]['action']=='ALLOW'
    decision,detail=await submit(general_service,b)
    assert decision['action']=='BLOCK'
    assert detail['graph_review']['hybrid']['matches']==1 and len(calls)==1
    assert detail['graph_review']['risk_assessment']['enforcement']=='diagnostic_only'


@async_test
async def test_different_asset(general_service):
    assert (await submit(general_service,samples(PAIRS[0])[0]))[0]['action']=='ALLOW'
    decision,detail=await submit(general_service,samples(PAIRS[1])[1])
    assert decision['action']=='ALLOW', (decision,detail)
    assert detail['graph_review']['matched_history_count']==0


@async_test
async def test_conflicting_operator(general_service):
    assert (await submit(general_service,samples(PAIRS[0])[0]))[0]['action']=='ALLOW'
    conflict=('노을연구원',*PAIRS[0][1:])
    decision,_=await submit(general_service,samples(conflict)[0])
    assert decision['action']=='HOLD'


@pytest.mark.parametrize('text',[
    '한빛연구원은 통합관리시스템을 운영하지 않는다.',
    '해당시스템의 점검 일정은 2031년 3월 12일이다.',
    '통합관리시스템 점검 일정은 3월 12일이다.',
    '한빛연구원은 비밀관리시스템을 운영한다.',
    '통합관리시스템의 점검 일정은 2031년 2월 30일이다.',
    '한빛연구원은 통합관리시스템을 운영한다. 비밀번호는 예시이다.',
    '한빛연구원은 통합관리시스템을 운영할 예정이다.',
    '오늘 점심은 김치찌개를 먹었다.',
    'Python에서 리스트 정렬을 알려줘.',
])
@async_test
async def test_unsupported_holds(general_service,text):
    decision,detail=await submit(general_service,text)
    assert decision['action']=='HOLD', (text,decision)
    assert detail['demo_message']['forwarded_text'] is None


@async_test
async def test_protected_header_blocks(general_service):
    decision,_=await submit(general_service,'-----BEGIN PRIVATE KEY-----')
    assert decision['action']=='BLOCK'


def test_category_scope_rejected():
    data=CLASS.model_dump(mode='json'); data['organization_id']='real-org'
    from security_engine.engines.classification.models import ClassificationPolicy
    with pytest.raises(ValueError):
        ClassificationPolicy.model_validate_json(json.dumps(data))


def test_legacy_policy_has_no_category_approval():
    assert not load_classification_policy(FIX/'mask-classification.json').synthetic_public_types

@pytest.mark.parametrize('mutation', ['wrong_value','wrong_state','wrong_subject','partial','extra_claim','wrong_span'])
@async_test
async def test_unverified_classification_holds(mutation):
    from security_engine.core.models import AnalysisResult
    text=samples(PAIRS[0])[1]
    source=body('graph-schedule').input.model_copy(update={'text':text})
    result=await extractor({text:mock_candidates(text,PAIRS[0],'schedule')})(source)
    assert classify(result,CLASS).recommended_grade=='O'
    data=result.model_dump(mode='json')
    statement=data['statements'][0]
    if mutation=='wrong_value':
        statement['object']['value']='2031-03-13'
    elif mutation=='wrong_state':
        statement['polarity']='negative'
    elif mutation=='wrong_subject':
        statement['subject']['entity_id']=next(e['entity_id'] for e in data['entities'] if e['entity_type']=='date')
    elif mutation=='partial':
        data['status']='partial';data['issues']=['invalid_data']
    elif mutation=='extra_claim':
        data['statements'].append({**statement,'statement_id':str(uuid4())})
    elif mutation=='wrong_span':
        statement['source_spans'][0]['start']=1
    changed=AnalysisResult.model_validate_json(json.dumps(data))
    assert classify(changed,CLASS).recommended_grade is None


@async_test
async def test_unregistered_schedule_without_particle(general_service):
    # Existing extraction supports an explicit system without a genitive particle.
    row=PAIRS[0]
    op,schedule=samples(row)
    schedule=schedule.replace('시스템의 ', '시스템 ',1)
    general_service.analyze_input=extractor({op:mock_candidates(op,row,'operation'),
                                            schedule:mock_candidates(schedule,row,'schedule')})
    assert (await submit(general_service,op))[0]['action']=='ALLOW'
    decision,view=await submit(general_service,schedule)
    assert decision['action']=='BLOCK'
    assert view['graph_review']['identity_basis']=='synthetic_scope_unique_name_assumption'

@async_test
async def test_previous_university_without_registered_names(general_service):
    row=('대구대학교','보안정보시스템',2026,12,5)
    op='대구대학교는 보안정보시스템을 운영한다.'
    schedule='보안정보시스템 점검 일정은 2026년 12월 5일이다.'
    assert all(r.text not in (op,schedule) for r in CLASS.public_approvals)
    assert not POL.graph.identities
    general_service.analyze_input=extractor({op:mock_candidates(op,row,'operation'),
                                            schedule:mock_candidates(schedule,row,'schedule')})
    assert (await submit(general_service,op))[0]['action']=='ALLOW'
    decision,view=await submit(general_service,schedule)
    assert decision['action']=='BLOCK'
    assert view['demo_message']['request_text']==schedule
