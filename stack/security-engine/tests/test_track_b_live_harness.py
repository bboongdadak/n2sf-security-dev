"""Smoke-test the evaluation harness using explicitly mocked local generation."""
import json
import httpx
from security_engine.synthetic_delivery.structured import StructuredOllamaClient
from security_engine.core.llm import OllamaSettings
import evaluate_track_b_live as harness
from test_track_b_graph import async_test
from test_track_b_compositional import OP, SCHEDULE, candidates


@async_test
async def test_harness_receipt_and_confusion(monkeypatch):
    known = {OP:candidates(OP,'operation'), SCHEDULE:candidates(SCHEDULE,'schedule')}
    def response(request):
        if request.method=='GET':
            return httpx.Response(200,json={'version':'0.40.19'})
        incoming=json.loads(request.content)
        source=json.loads(incoming['messages'][-1]['content'])['source']
        return httpx.Response(200,json={'model':incoming['model'],'done':True,'done_reason':'stop',
            'message':{'role':'assistant','content':json.dumps(known[source],ensure_ascii=False)}})
    monkeypatch.setattr(harness, 'StructuredOllamaClient',
                        lambda settings: StructuredOllamaClient(settings,transport=httpx.MockTransport(response)))
    rows=await harness.run_case({'id':'harness-smoke','category':'smoke', 'turns':[
        {'text':OP,'expected':'ALLOW'}, {'text':SCHEDULE,'expected':'BLOCK'}]},OllamaSettings(),False)
    assert [r['actual'] for r in rows]==['ALLOW','BLOCK'],rows
    assert [r['received'] for r in rows]==[True,False]
    assert all(r['pass'] and r['analysis'] and r['graph'] for r in rows)
    assert harness.summarize(rows)['confusion']=={'ALLOW':{'ALLOW':1},'BLOCK':{'BLOCK':1}}
    # An unexpected receipt is counted even if the expected risk classification differs.
    bad={**rows[0],'expected':'BLOCK','pass':False}
    assert harness.summarize([bad])['unexpected_receipts']==1
