"""Real extractor/graph/DIFC with mocked model transport; no real provider calls."""
import asyncio
import json
from uuid import uuid4

import pytest
from test_track_b_integration import setup, envelope, NEW, FOLLOW, CHAT
from test_track_b_general import extractor, mock_candidates, samples
from security_engine.core.models import AnalysisStatus, AnalysisIssueCode
from security_engine.engines.classification import classify
from source_redaction import candidate
from integration_dashboard import read_dashboard, detail
from live_pilot import Pilot

ROW=('대구대학교','자료보관시스템',2043,4,6)
OP,SCHED=samples(ROW)
OPS=mock_candidates(OP,ROW,'operation')
EMPTY={'entities':[],'attributes':[],'relations':[]}


def raw_mixed(clause, owner, value, predicate='ip_address', *, error=False):
    entities=OPS['entities']+[{'name':owner,'type':'device' if predicate=='ip_address' else 'project'}]
    if error:
        # A hallucinated mention cannot be accepted by exact-offset verification.
        entities.append({'name':'원문에존재하지않는허위개체','type':'organization'})
    attr={'subject':owner,'predicate':predicate,'value':value,'evidence':clause,
          'polarity':'positive','certainty':'certain','is_hypothetical':False}
    return {'entities':entities,'attributes':[attr],'relations':OPS['relations']}


@pytest.mark.parametrize('clause,owner,value,predicate',[
    ('솔바람장치의 IP 주소는 192.0.2.99이다.','솔바람장치','192.0.2.99','ip_address'),
    ('자료보관시스템의 IP 주소는 192.0.2.31이다.','자료보관시스템','192.0.2.31','ip_address'),
    ('장비 A의 IP 주소는 192.0.2.10이다.','장비 A','192.0.2.10','ip_address'),
    ('장비 B의 IP는 192.0.2.20이다.','장비 B','192.0.2.20','ip_address'),
    ('사업 예산은 500만원이다.','사업','500만원','budget'),
    ('푸른사업의 예산은 730만원입니다.','푸른사업','730만원','budget'),
])
@pytest.mark.parametrize('position',['after','before'])
def test_model_omission_or_invalid_source_still_requires_new_analysis(tmp_path,clause,owner,value,predicate,position):
    async def run():
        mixed=OP+' '+clause if position=='after' else clause+' '+OP
        transport=extractor({mixed:raw_mixed(clause,owner,value,predicate,error=True),OP:OPS})
        calls=[]
        async def analyze(inp):
            calls.append(inp.text)
            return await transport(inp)
        b,g=setup(tmp_path,analyze)
        p=Pilot(tmp_path,bridge=b,explicit_modes=True)
        r=await b.evaluate(mixed,g)
        assert r.response.action=='MASK',r.evidence
        assert calls==[mixed,OP]
        assert r.response.masked_prompt==OP and r.evidence['replacement_grade']=='O'
        assert r.evidence['original']['status']!='success'
        assert r.evidence['mask_recovery']['status']=='replacement_approved'
        assert r.evidence['original']['analysis_id']!=r.evidence['replacement']['analysis_id']
        assert b.journal.history(b.policy_hash)==[]
        assert p.issue_review(r,NEW)['approved_prompt']==OP
        assert p.authorize(envelope(OP),'conversation')=='pilot_mask_authorized'
        assert b.journal.history(b.policy_hash)[0].analysis.input.text==OP
        d=detail(tmp_path,read_dashboard(tmp_path)[0])
        assert d['analyses'][0]['variant']=='masked'
        assert d['browser_audit']['mask_recovery']['source_grade']=='S'
        assert value not in json.dumps(d,ensure_ascii=False)
        assert value.encode() not in b.journal.path.read_bytes()
    asyncio.run(run())


def test_complete_model_omits_sensitive_statement(tmp_path):
    async def run():
        mixed=OP+' 장비 C의 IP 주소는 192.0.2.44이다.'
        b,g=setup(tmp_path,extractor({mixed:OPS,OP:OPS}))
        r=await b.evaluate(mixed,g)
        assert r.response.action=='MASK',r.evidence
        assert r.evidence['mask_recovery']['original_model_grade'] is None
        assert r.evidence['original']['classification']['recommended_grade'] is None
        assert r.evidence['original_grade']=='S' # independent protective source rule
    asyncio.run(run())


@pytest.mark.parametrize('kind',['partial','unresolved','failed','sensitive','reused'])
def test_replacement_never_approved_without_new_complete_public_proof(tmp_path,kind):
    async def run():
        clause='장비 A의 IP 주소는 192.0.2.10이다.'; mixed=OP+' '+clause
        raw=raw_mixed(clause,'장비 A','192.0.2.10',error=True)
        bad=OPS|{'entities':OPS['entities']+[{'name':'허위개체','type':'organization'}]} if kind=='partial' else EMPTY
        base=extractor({mixed:raw,OP:bad if kind in ('partial','unresolved') else OPS})
        first=None
        async def analyze(inp):
            nonlocal first
            result=await base(inp)
            if inp.text==mixed:
                first=result; return result
            if kind=='failed':
                return result.model_copy(update={'status':AnalysisStatus.FAILED,'issues':(AnalysisIssueCode.PROCESSING_ERROR,), 'entities':(), 'mentions':(), 'statements':()})
            if kind=='reused':
                return result.model_copy(update={'metadata':first.metadata})
            if kind=='sensitive':
                # Exact replacement is a different restricted statement. Covered
                # separately by the real restricted remainder test below.
                return first
            return result
        b,g=setup(tmp_path,analyze)
        r=await b.evaluate(mixed,g)
        assert r.response.action in ('BLOCK','HOLD'),r.evidence
        assert r.approved is None and b.journal.history(b.policy_hash)==[]
        assert not Pilot(tmp_path,bridge=b,explicit_modes=True).issue_review(r,NEW)['may_submit']
    asyncio.run(run())


@pytest.mark.parametrize('text',[
    OP+' 장비 A의 IP 주소는 999.0.2.10이다.',
    OP+' 장비 A의 IP 주소는 192.0.2.10이라고 가정한다.',
    OP+' "장비 A의 IP 주소는 192.0.2.10이다."',
    OP+' 장비 A의 IP 주소는 192.0.2.10이다. 비공개 자료이다.',
    OP+' 장비 A의 IP 주소는 192.0.2.10이다. -----BEGIN PRIVATE KEY-----',
    '장비 A의 IP 주소는 192.0.2.10이다.',
    OP+' 장비 A의 IP 주소는 192.0.2.10이다. 알려줘.',
])
def test_unverified_or_unsafe_text_never_released(tmp_path,text):
    async def run():
        # Return a verified operation only; the rest is not independently
        # approved. Unknown remaining text must not disappear.
        b,g=setup(tmp_path,extractor({text:OPS}))
        r=await b.evaluate(text,g)
        assert r.response.action in ('BLOCK','HOLD'),r.evidence
        assert r.approved is None and b.journal.history(b.policy_hash)==[]
    asyncio.run(run())


def test_existing_combination_block_preserved(tmp_path):
    async def run():
        mixed=SCHED+' 솔바람장치의 IP 주소는 192.0.2.99이다.'
        b,g=setup(tmp_path,extractor({OP:OPS,SCHED:mock_candidates(SCHED,ROW,'schedule'),mixed:mock_candidates(SCHED,ROW,'schedule')}))
        a=await b.evaluate(OP,g); assert a.response.action=='ALLOW'; b.release(a)
        r=await b.evaluate(mixed,g)
        assert r.response.action=='BLOCK' and r.response.reason_code=='combination_grade_restricted',r.evidence
        assert len(b.journal.history(b.policy_hash))==1
    asyncio.run(run())


def test_unrelated_restricted_evidence_not_discarded(tmp_path):
    async def run():
        # Evaluation is a different configured S rule not handled by this fallback.
        ip='솔바람장치의 IP 주소는 192.0.2.99이다.'
        budget='푸른사업의 평가 점수는 90점이다.'
        body=OP+' '+ip+' '+budget
        raw=raw_mixed(ip,'솔바람장치','192.0.2.99',error=True)
        raw['entities'].append({'name':'푸른사업','type':'project'})
        raw['attributes'].append({'subject':'푸른사업','predicate':'evaluation','value':'90점','evidence':budget,'polarity':'positive','certainty':'certain','is_hypothetical':False})
        b,g=setup(tmp_path,extractor({body:raw,OP+'  '+budget:EMPTY}))
        r=await b.evaluate(body,g)
        assert r.response.action in ('BLOCK','HOLD') and r.approved is None
        assert b.journal.history(b.policy_hash)==[]
    asyncio.run(run())


def test_source_redaction_proxy_rejects_original(tmp_path):
    async def run():
        clause='장비 A의 IP 주소는 192.0.2.10이다.'; text=OP+' '+clause
        b,g=setup(tmp_path,extractor({text:OPS,OP:OPS}))
        r=await b.evaluate(text,g); assert r.response.action=='MASK',r.evidence
        p=Pilot(tmp_path,bridge=b,explicit_modes=True)
        assert p.issue_review(r,NEW)['may_submit']
        assert p.authorize(envelope(text),'conversation')!='pilot_mask_authorized'
        assert b.journal.history(b.policy_hash)==[]
    asyncio.run(run())
