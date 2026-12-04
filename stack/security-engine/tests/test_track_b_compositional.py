"""Composition and proof checks; mocked generation, not a model benchmark."""
import pytest
from test_track_b_graph import async_test, body, submit
from test_track_b_general import CLASS, general_service, extractor, mock_candidates
from security_engine.engines.classification import classify
from security_engine.core.models import AnalysisResult

ROW = ('솔빛연구소', '자료연계시스템', 2036, 7, 9)
OP = '솔빛연구소는 자료연계시스템을 운영하고 있다.'
REVERSE_OP = '자료연계시스템은 솔빛연구소가 운영한다.'
SCHEDULE = '자료연계시스템의 점검 예정일은 2036-07-09이다.'
OTHER = '기록관리시스템의 일정은 2036.7.9이다.'
PLANNED = '자료연계시스템은 2036-07-09에 정기 점검할 예정이다.'


def candidates(text, kind, row=ROW):
    data = mock_candidates(text, row, kind)
    if kind == 'schedule':
        data['attributes'][0]['value'] = '2036-07-09' if '-' in text else '2036.7.9'
    return data


@pytest.mark.parametrize('text,kind', [(OP,'operation'),(REVERSE_OP,'operation'),(SCHEDULE,'schedule'),(PLANNED,'schedule')])
@async_test
async def test_varied_forms(text,kind):
    src=body('graph-schedule').input.model_copy(update={'text':text})
    analysis=await extractor({text:candidates(text,kind)})(src)
    assert analysis.status == 'success', analysis
    assert classify(analysis,CLASS).recommended_grade=='O', analysis


def joined(a,b,kind='schedule',row=ROW):
    left=candidates(a,'operation'); right=candidates(b,kind,row)
    # Repeated mentions require explicit source coordinates.
    for e in left['entities']:
        e['start']=a.index(e['name'])
    for e in right['entities']:
        e['start']=len(a)+1+b.index(e['name'])
    for e in right['attributes']+right['relations']:
        e['start']=len(a)+1
    return {key:left[key]+right[key] for key in left}


@async_test
async def test_composed_different_assets_then_matching(general_service):
    other_row=('해든기관','기록관리시스템',2036,7,9)
    text=OP+' '+OTHER
    general_service.analyze_input=extractor({text:joined(OP,OTHER,row=other_row), SCHEDULE:candidates(SCHEDULE,'schedule')})
    decision,detail=await submit(general_service,text)
    assert decision['action']=='ALLOW',(decision,detail)
    decision,detail=await submit(general_service,SCHEDULE)
    assert decision['action']=='BLOCK',(decision,detail)


@async_test
async def test_composed_same_asset_is_not_forwarded(general_service):
    text=OP+' '+SCHEDULE
    general_service.analyze_input=extractor({text:joined(OP,SCHEDULE)})
    decision,detail=await submit(general_service,text)
    # The synthetic policy attests identical system names in this scope.
    # The graph projection now joins independently verified mentions.
    assert decision['action']=='BLOCK',(decision,detail)
    assert detail['graph_review']['rule_predicates']==['operating_schedule']
    assert detail['demo_message']['forwarded_text'] is None


@async_test
async def test_uncovered_tail_is_not_approved():
    text=OP+' 외부에는 아직 알려지지 않았다.'
    source=body('graph-schedule').input.model_copy(update={'text':text})
    result=await extractor({text:candidates(OP,'operation')})(source)
    assert classify(result,CLASS).recommended_grade is None


@async_test
async def test_removed_claim_is_not_approved():
    text=OP+' '+SCHEDULE
    source=body('graph-schedule').input.model_copy(update={'text':text})
    result=await extractor({text:joined(OP,SCHEDULE)})(source)
    data=result.model_dump(mode='json')
    data['statements']=[s for s in data['statements'] if s['predicate']=='operates']
    altered=AnalysisResult.model_validate_json(__import__('json').dumps(data))
    assert classify(altered,CLASS).recommended_grade is None
