"""Re-ground inverted attribute-label arguments without trusting model roles."""
import pytest
from security_engine.engines.classification import classify
from test_track_b_graph import async_test, body, submit
from test_track_b_general import CLASS, extractor, general_service, mock_candidates
from test_track_b_source_reconciliation import loop


@pytest.mark.parametrize('name,label,tail,kind,predicate,value', [
    ('행정지원시스템','정기 점검 예정일','2033년 6월 14일이다.','information_system','scheduled_for','2033-06-14'),
    ('기록검색시스템','수시 정비 예정일','2040년 2월 29일이다.','information_system','scheduled_for','2040-02-29'),
    ('자료수집시스템','IP 주소','192.0.2.54이다.','information_system','ip_address','192.0.2.54'),
    ('환경개선사업','예산','500만원이다.','project','budget',5000000),
])
@async_test
async def test_inverse_attribute_roles(name,label,tail,kind,predicate,value):
    text=f'{name}의 {label}은 {tail}' if label.endswith('일') or label.endswith('산') else f'{name}의 {label}는 {tail}'
    data=loop(name,text,kind)
    data['relations'][0]['subject']=label
    source=body('graph-schedule').input.model_copy(update={'text':text})
    result=await extractor({text:data})(source)
    assert result.status=='success',result
    assert len(result.statements)==1
    assert result.statements[0].predicate==predicate
    assert str(result.statements[0].object.value)==str(value)
    if predicate=='scheduled_for':
        assert classify(result,CLASS).recommended_grade=='O'
    else:
        assert classify(result,CLASS).recommended_grade!='O'


@pytest.mark.parametrize('mutation',['foreign_owner','foreign_label','wrong_date','fake_quote','bad_offset',
    'negative','missing_owner','label_entity','partial_quote','invalid_date','extra_claim','owner_conflict'])
@async_test
async def test_inverse_roles_no_unsafe_recovery(mutation):
    name='항로관리시스템'; label='정기 점검 예정일'; tail='2042년 2월 8일이다.'
    if mutation=='invalid_date': tail=tail.replace('8일','30일')
    text=f'{name}의 {label}은 {tail}'
    data=loop(name,text); raw=data['relations'][0]; raw['subject']=label
    if mutation=='foreign_owner': raw['object']='다른시스템'
    if mutation=='foreign_label': raw['subject']='비밀번호'
    if mutation=='wrong_date': raw['subject']='2042년 2월 9일'
    if mutation=='fake_quote': raw['evidence']=text.replace('8일','9일')
    if mutation=='bad_offset': raw['start']=1
    if mutation=='negative': raw['polarity']='negative'
    if mutation=='missing_owner': data['entities']=[]
    if mutation=='label_entity': data['entities'].append({'name':label,'type':'project'})
    if mutation=='partial_quote': raw['evidence']=f'{label}은 {tail}'
    if mutation=='extra_claim': data['relations'].append({**raw,'subject':'다른시스템'})
    if mutation=='owner_conflict': data['entities'].append({'name':name,'type':'organization'})
    result=await extractor({text:data})(body('graph-schedule').input.model_copy(update={'text':text}))
    assert classify(result,CLASS).recommended_grade!='O',result


@pytest.mark.parametrize('reverse',[False,True])
@async_test
async def test_inverse_roles_delivery(general_service,reverse):
    row=('한결연구원','행정지원시스템',2033,6,14)
    op=f'{row[0]}은 {row[1]}을 운영한다.'
    schedule=f'{row[1]}의 정기 점검 예정일은 2033년 6월 14일이다.'
    data=loop(row[1],schedule)
    data['relations'][0]['subject']='정기 점검 예정일'
    general_service.analyze_input=extractor({op:mock_candidates(op,row,'operation'),schedule:data})
    first,second=(schedule,op) if reverse else (op,schedule)
    assert (await submit(general_service,first))[0]['action']=='ALLOW'
    decision,detail=await submit(general_service,second)
    assert decision['action']=='BLOCK',(decision,detail)
    assert detail['graph_review']['matched_history_count']==1
    assert detail['demo_message']['forwarded_text'] is None
