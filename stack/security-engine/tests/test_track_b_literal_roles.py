"""Role-independent literal reconciliation; replay, not live model accuracy."""
import pytest
from security_engine.engines.classification import classify
from test_track_b_graph import async_test, body, submit
from test_track_b_general import CLASS, extractor, general_service, mock_candidates
from test_track_b_source_reconciliation import loop


@pytest.mark.parametrize('name,text,kind,predicate,literal,normalized', [
    ('연구자료관리시스템','연구자료관리시스템의 점검 예정일은 2027년 6월 17일이다.',
     'information_system','scheduled_for','2027년 6월 17일','2027-06-17'),
    ('관측자료시스템','관측자료시스템의 정기 점검 예정일은 2044년 2월 29일이다.',
     'information_system','scheduled_for','2044-02-29','2044-02-29'),
    ('기록연계시스템','기록연계시스템은 2045-08-01에 정기 점검할 예정이다.',
     'information_system','scheduled_for','2045년 8월 1일','2045-08-01'),
    ('자료수집시스템','자료수집시스템의 IP 주소는 192.0.2.54이다.',
     'information_system','ip_address','192.0.2.54','192.0.2.54'),
    ('환경개선사업','환경개선사업의 예산은 500만원이다.',
     'project','budget','5,000,000원',5000000),
])
@pytest.mark.parametrize('reverse',[False,True])
@async_test
async def test_literal_roles(name,text,kind,predicate,literal,normalized,reverse):
    data=loop(name,text,kind)
    raw=data['relations'][0]
    raw['subject' if reverse else 'object']=literal
    source=body('graph-schedule').input.model_copy(update={'text':text})
    result=await extractor({text:data})(source)
    assert result.status=='success',result
    assert len(result.statements)==1
    assert result.statements[0].predicate==predicate
    assert result.statements[0].object.value==normalized
    assert (classify(result,CLASS).recommended_grade=='O')==(predicate=='scheduled_for')


@pytest.mark.parametrize('mutation', [
    'different_value','invalid_value','different_owner','missing_owner','wrong_quote',
    'partial_quote','wrong_offset','negative','uncertain','hypothetical',
    'value_as_entity','extra_relation','other_attribute_predicate',
])
@async_test
async def test_reversed_literal_negative_controls(mutation):
    name='교통연계시스템'; text=f'{name}의 점검 예정일은 2044년 2월 29일이다.'
    data=loop(name,text); raw=data['relations'][0]
    raw['subject']='2044년 2월 29일'
    if mutation=='different_value': raw['subject']='2044년 2월 28일'
    if mutation=='invalid_value': raw['subject']='2044년 2월 30일'
    if mutation=='different_owner': raw['object']='다른시스템'
    if mutation=='missing_owner': data['entities']=[]
    if mutation=='wrong_quote': raw['evidence']=text.replace('29일','28일')
    if mutation=='partial_quote': raw['evidence']=text.split('의 ',1)[1]
    if mutation=='wrong_offset': raw['start']=1
    if mutation=='negative': raw['polarity']='negative'
    if mutation=='uncertain': raw['certainty']='uncertain'
    if mutation=='hypothetical': raw['is_hypothetical']=True
    if mutation=='value_as_entity': data['entities'].append({'name':raw['subject'],'type':'organization'})
    if mutation=='extra_relation': data['relations'].append({**raw,'subject':'다른시스템'})
    if mutation=='other_attribute_predicate': raw['predicate']='budget'
    result=await extractor({text:data})(body('graph-schedule').input.model_copy(update={'text':text}))
    assert result.status!='success',result
    assert classify(result,CLASS).recommended_grade!='O',result


@pytest.mark.parametrize('reverse',[False,True])
@async_test
async def test_literal_roles_delivery(general_service,reverse):
    row=('은빛연구소','신호관리시스템',2044,2,29)
    op=f'{row[0]}는 {row[1]}을 운영한다.'
    schedule=f'{row[1]}의 점검 예정일은 2044년 2월 29일이다.'
    data=loop(row[1],schedule)
    data['relations'][0]['subject']='2044년 2월 29일'
    general_service.analyze_input=extractor({op:mock_candidates(op,row,'operation'),schedule:data})
    first,second=(schedule,op) if reverse else (op,schedule)
    assert (await submit(general_service,first))[0]['action']=='ALLOW'
    decision,detail=await submit(general_service,second)
    assert decision['action']=='BLOCK',(decision,detail)
    assert detail['graph_review']['matched_history_count']==1
    assert detail['demo_message']['forwarded_text'] is None
