"""Actual Track B extraction + policy + ASGI + Track A final gate; model transport mocked."""
import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path
from uuid import uuid4
import httpx
import pytest
from fastapi import FastAPI

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
sys.path.insert(0,str(BASE.parent/'stack/security-engine/tests'))
from test_track_b_general import extractor, samples, mock_candidates
from test_live_pilot import conv,prep,raw,web_turn
from test_proxy import addon,flow
from live_pilot import Pilot,install_live_pilot
from pilot_contract import (MARKER,INTEGRATION_MARKER,FOLLOWUP_MARKER,MOCK_MARKER,CONVERSATION,PREPARE,epoch)
from track_b_bridge import TrackBBridge
from ui_preflight import install_ui_preflight
from integration_dashboard import install_dashboard,read_dashboard

ROW=('샛별연구원','자료연계시스템',2041,3,17)
OTHER=('솔빛연구원','기록조회시스템',2042,5,11)
OP,SCHED=samples(ROW)
OTHER_OP,OTHER_SCHED=samples(OTHER)
IP='솔바람장치의 IP 주소는 192.0.2.99이다.'
MIXED=OP+' '+IP
CLIENT='1:'+('a'*32)
CHAT=str(uuid4())
NEW={'client':CLIENT,'chat_id':'new'}
FOLLOW={'client':CLIENT,'chat_id':CHAT}
HEADERS={'Origin':'chrome-extension://'+'a'*32,'X-N2SF-UI-Token':'a'*64}


def mock_analyzer():
    op=mock_candidates(OP,ROW,'operation')
    attr={'subject':'솔바람장치','predicate':'ip_address','value':'192.0.2.99','evidence':IP,'polarity':'positive','certainty':'certain','is_hypothetical':False}
    ip={'entities':[{'name':'솔바람장치','type':'device'}],'relations':[],'attributes':[attr]}
    mixed={'entities':op['entities']+ip['entities'],'relations':op['relations'],'attributes':ip['attributes']}
    return extractor({OP:op,SCHED:mock_candidates(SCHED,ROW,'schedule'),OTHER_OP:mock_candidates(OTHER_OP,OTHER,'operation'),OTHER_SCHED:mock_candidates(OTHER_SCHED,OTHER,'schedule'),IP:ip,MIXED:mixed})


def setup(state, analyze=None, *, audit=None):
    (state/'ui-preflight.token').write_text('a'*64)
    generation=hashlib.sha256(b'a'*64).hexdigest()+':'+('b'*32)
    for name in (MARKER,INTEGRATION_MARKER,FOLLOWUP_MARKER): (state/name).write_text(generation)
    return TrackBBridge(state,analyze or mock_analyzer(),audit=audit),generation


def envelope(text,chat=None):
    d=conv(text);d['messages'][0]['id']=str(uuid4())
    if chat: d['conversation_id']=chat
    else: d['parent_message_id']='client-created-root'
    return raw(d)


async def preflight(client, text, scope):
    r=await client.post('/ui-preflight',json={'prompt':text,'scope':scope},headers=HEADERS)
    assert r.status_code==202,r.text
    job=r.json()['job_id']
    for _ in range(100):
        r=await client.post('/ui-preflight',json={'job_id':job},headers=HEADERS)
        if r.json()['state'] in ('done','review'): return r.json()
        await asyncio.sleep(.01)
    pytest.fail('preflight_not_done')


def test_first_web_notice_passes_both_proxy_stages(addon, monkeypatch):
    from types import SimpleNamespace
    from audit_api import records
    from audit_store import AuditStore

    async def run():
        app = FastAPI()
        audit = app.state.audit = AuditStore(addon.state)
        password = uuid4().hex
        audit.configure('admin', password)
        bridge, _ = setup(addon.state, audit=audit)
        install_live_pilot(app, addon.state, addon.token, bridge=bridge, explicit_modes=True)
        install_ui_preflight(app, 'a'*64)
        client = httpx.AsyncClient
        transport = httpx.ASGITransport(app=app)
        async with client(transport=transport, base_url='http://127.0.0.1') as c:
            decision = await preflight(c, OP, NEW)
        assert decision['action'] == 'ALLOW' and decision['may_submit']
        monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=transport, **kw))
        prepare, send = web_turn(OP)
        for path, body in ((PREPARE, prepare), (CONVERSATION, send)):
            f = flow()
            f.request.path, f.request.raw_content = path, raw(body)
            addon.requestheaders(f)
            await addon.request(f)
            assert f.response is None and f.request.raw_content == raw(body)
        rid = decision['request_id']
        event = f.metadata['n2sf_browser_event']
        assert event['request_id'] == rid and event['reason_code'] == 'pilot_allow_authorized'
        assert f.request.headers['accept-encoding'] == 'identity'
        f.response = SimpleNamespace(status_code=200, headers={'content-type':'text/event-stream'}, stream=False)
        addon.responseheaders(f)
        message = {'author':{'role':'assistant'}, 'content':{'content_type':'text', 'parts':['모의 응답 본문']}}
        body = ('data: '+json.dumps({'message':message}, ensure_ascii=False)+'\n\ndata: [DONE]\n\n').encode()
        assert b''.join(f.response.stream(bytes([n])) for n in body) == body
        addon.response(f)
        auth = audit.authenticate('admin', password)
        assert audit.reveal(rid, 'admin', '연결 점검', auth, response=True)['text'] == '모의 응답 본문'
        assert '모의 응답 본문' not in (addon.state/'proxy-events.jsonl').read_text()
        assert '모의 응답 본문'.encode() not in audit.path.read_bytes()
        assert records(audit, addon.state, rid)[0]['http_status'] == 200
        history, count = bridge.journal.confirmed_history(bridge.policy_hash, rid, str(uuid4()))
        assert count == 1 and [prior.analysis.input.text for prior in history] == [OP]
    asyncio.run(run())


@pytest.mark.parametrize('action,reason', [('ALLOW','protection_lost'), ('MASK','integration_mode_changed')])
def test_withheld_after_release_is_not_pending_history(addon, monkeypatch, action, reason):
    from integration_dashboard import detail

    bridge, generation = setup(addon.state)
    rid = str(uuid4())
    review = asyncio.run(bridge.evaluate(MIXED if action == 'MASK' else OP, generation,
                                         request_id=rid, thread_id=rid))
    assert review.response.action == action and review.approved.input.text == OP
    app = FastAPI()
    install_live_pilot(app, addon.state, addon.token, bridge=bridge, explicit_modes=True)
    assert app.state.live_pilot.issue_review(review, NEW)['may_submit']

    async def interrupt(result):
        assert result.status_code == 200
        if reason == 'protection_lost':
            monkeypatch.setattr(addon, 'permitted', lambda f: False)
        else:
            (addon.state/INTEGRATION_MARKER).write_text('')
    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=httpx.ASGITransport(app=app),
                        event_hooks={'response':[interrupt]}, **kw))
    f = flow()
    f.request.path, f.request.raw_content = CONVERSATION, envelope(OP)
    asyncio.run(addon.request(f))
    assert f.response.status_code == 403 and 'n2sf_browser_event' not in f.metadata
    assert json.loads(f.response.content) == dict(request_id=rid, action='HOLD', reason_code=reason)
    addon.response(f)
    assert bridge.journal.confirmed_history(bridge.policy_hash, rid, str(uuid4())) == ([], 1)
    saved = detail(addon.state, read_dashboard(addon.state)[0])
    assert saved['browser_audit']['transmission_status'] == 'NOT_FORWARDED'
    assert saved['exposure']['uncertain'] == 0


@pytest.mark.parametrize('status,reason,linked', [
    (403,'pilot_allow_authorized',CHAT), (200,'pilot_prepare_authorized',CHAT),
    (200,'pilot_mask_authorized','malformed')])
def test_rejected_release_never_binds_returned_id(addon, monkeypatch, status, reason, linked):
    setup(addon.state)
    client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(status, json={'reason_code':reason,'request_id':linked}))
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: client(transport=transport, **kw))
    f = flow()
    f.request.path, f.request.raw_content = CONVERSATION, envelope(OP)
    asyncio.run(addon.pilot_release(f, 'local-id', 'conversation'))
    assert f.response.status_code == 403 and 'n2sf_browser_event' not in f.metadata
    event = json.loads((addon.state/'proxy-events.jsonl').read_text())
    assert event['request_id']=='local-id' and event['action']=='HOLD'


@pytest.mark.parametrize('outcome,status,expected', [
    ('UPSTREAM_HEADERS',200,'HOLD'), ('UPSTREAM_UNCONFIRMED',None,'HOLD'),
    ('UPSTREAM_RESPONDED',403,'ALLOW'), ('UPSTREAM_RESPONDED',200,'BLOCK'),
])
def test_only_confirmed_same_chat_deliveries_enter_history(tmp_path,outcome,status,expected):
    from audit_store import AuditStore
    audit=AuditStore(tmp_path)
    audit.configure('admin',uuid4().hex)
    bridge,generation=setup(tmp_path,audit=audit)
    async def run():
        root=str(uuid4())
        first=await bridge.evaluate(MIXED,generation,request_id=root,thread_id=root)
        assert first.response.action=='MASK' and first.approved.input.text==OP
        bridge.release(first)
        event=dict(request_id=root,destination='chatgpt.com',action='MASK',stage='conversation',
                   outcome=outcome,status=status)
        prepare=dict(event,stage='prepare',outcome='UPSTREAM_RESPONDED',status=200)
        (tmp_path/'proxy-events.jsonl').write_text(json.dumps(prepare)+'\n'+json.dumps(event)+'\n')
        same=await bridge.evaluate(SCHED,generation,thread_id=root)
        assert same.response.action==expected, same.evidence
        if expected=='HOLD':
            assert same.response.reason_code=='delivery_pending'
        else:
            assert same.evidence['prior_confirmed_deliveries']==int(expected=='BLOCK')
            if expected=='ALLOW':
                bridge.release(same)
        fresh=str(uuid4())
        other=await bridge.evaluate(SCHED,generation,request_id=fresh,thread_id=fresh)
        assert other.response.action=='ALLOW' and other.evidence['prior_confirmed_deliveries']==0
        unknown=await bridge.evaluate(SCHED,generation,thread_id=str(uuid4()))
        assert unknown.response.action=='HOLD' and unknown.response.reason_code=='history_unverified'
    asyncio.run(run())


@pytest.mark.parametrize('reverse',[False,True])
def test_novel_combination(tmp_path,reverse):
    async def run():
        b,g=setup(tmp_path)
        first,last=(SCHED,OP) if reverse else (OP,SCHED)
        a=await b.evaluate(first,g)
        assert a.response.action=='ALLOW',a.evidence
        b.release(a)
        second=await b.evaluate(last,g)
        assert second.response.action=='BLOCK',second.evidence
        assert second.response.reason_code=='combination_grade_restricted'
        assert second.evidence['graph']['rule_predicates']==['operating_schedule']
        assert second.evidence['graph']['matched_history_count']==1
        assert len(b.journal.history(b.policy_hash))==1
    asyncio.run(run())


@pytest.mark.parametrize('scope,detail',[
    (None,'scope_missing'),
    ({'client':'missing','chat_id':'new'},'scope_client_invalid'),
    ({'client':CLIENT,'chat_id':'unsupported'},'scope_route_unsupported'),
    (FOLLOW,'scope_chat_unregistered'),
])
def test_track_b_early_hold_is_specific_and_private(tmp_path,scope,detail):
    async def run():
        bridge,_=setup(tmp_path)
        app=FastAPI()
        install_live_pilot(app,tmp_path,'local',bridge=bridge,explicit_modes=True)
        install_ui_preflight(app,'a'*64)
        (tmp_path/'route-diagnostics.enabled').touch()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1') as client:
            r=await client.post('/ui-preflight',json={'prompt':OP,'scope':scope},headers=HEADERS)
            assert r.status_code==200
            assert r.json()==dict(state='done',action='HOLD',may_submit=False,
                                  reason_code='pilot_chat_scope_unverified',scope_detail=detail)
            trace=(tmp_path/'pilot-trace.jsonl').read_text()
            assert json.loads(trace)['reason']==detail
            assert not any(value in trace for value in (CHAT,CLIENT,OP))
            assert not read_dashboard(tmp_path) and app.state.live_pilot.grant is None
    asyncio.run(run())


def test_mask_reanalysis_and_history(tmp_path):
    async def run():
        b,g=setup(tmp_path)
        r=await b.evaluate(MIXED,g)
        assert r.response.action=='MASK',r.evidence
        assert r.response.masked_prompt==OP
        assert r.evidence['original_grade']=='S' and r.evidence['replacement_grade']=='O'
        assert r.evidence['original']['analysis_id']!=r.evidence['replacement']['analysis_id']
        b.release(r)
        prior=b.journal.history(b.policy_hash)
        assert len(prior)==1 and prior[0].analysis.input.text==OP
        assert b'192.0.2.99' not in b.journal.path.read_bytes()
        assert (await b.evaluate(SCHED,g)).response.action=='BLOCK'
        assert (await b.evaluate(OTHER_OP,g)).response.action=='ALLOW'
    asyncio.run(run())


@pytest.mark.parametrize('text,action',[(IP,'BLOCK'),('새로운 의미 미확인 문장','HOLD'),('가상 박람회 안내 책자입니다.','HOLD')])
def test_no_fixture_approval(tmp_path,text,action):
    async def run():
        b,g=setup(tmp_path)
        r=await b.evaluate(text,g)
        assert r.response.action==action
        assert b.journal.history(b.policy_hash)==[]
    asyncio.run(run())


def test_durable_possible_history(tmp_path):
    async def run():
        b,g=setup(tmp_path)
        r=await b.evaluate(OP,g); b.release(r)
        b=TrackBBridge(tmp_path,mock_analyzer())
        assert (await b.evaluate(SCHED,g)).response.action=='BLOCK'
        assert len(b.journal.history(b.policy_hash))==1
    asyncio.run(run())


@pytest.mark.parametrize('attack',['tamper','original_mask','replay','wrong_chat','expired','disabled','wrong_scope','missing_scope','audit_failure'])
def test_final_gate(tmp_path,attack):
    async def run():
        b,g=setup(tmp_path)
        p=Pilot(tmp_path,bridge=b,explicit_modes=True)
        r=await b.evaluate(MIXED,g)
        if attack in ('wrong_scope','missing_scope'):
            assert not p.issue_review(r,{'client':'bad','chat_id':'new'} if attack=='wrong_scope' else None)['may_submit']
            assert b.journal.history(b.policy_hash)==[]; return
        grant=p.issue_review(r,NEW)
        assert grant['may_submit'] and grant['approved_prompt']==OP
        if attack=='expired': p.grant['expires']=0
        if attack=='disabled': (tmp_path/INTEGRATION_MARKER).unlink()
        if attack=='audit_failure': b.release=lambda _: (_ for _ in ()).throw(OSError())
        body=envelope('tampered' if attack=='tamper' else MIXED if attack=='original_mask' else OP,CHAT if attack=='wrong_chat' else None)
        if attack=='replay':
            assert p.authorize(body,'conversation')=='pilot_mask_authorized'
            assert len(b.journal.history(b.policy_hash))==1
            assert p.authorize(body,'conversation')=='pilot_no_grant'
        else:
            assert p.authorize(body,'conversation') not in ('pilot_mask_authorized','pilot_allow_authorized')
            assert b.journal.history(b.policy_hash)==[]
    asyncio.run(run())


def test_concurrent_history_change(tmp_path):
    async def run():
        b,g=setup(tmp_path)
        a=await b.evaluate(OP,g); c=await b.evaluate(SCHED,g)
        assert a.response.action==c.response.action=='ALLOW'
        b.release(a)
        with pytest.raises(ValueError,match='history_changed'): b.release(c)
        assert len(b.journal.history(b.policy_hash))==1
    asyncio.run(run())


def test_model_failure(tmp_path):
    async def bad(_): raise TimeoutError()
    async def run():
        b,g=setup(tmp_path,bad)
        r=await b.evaluate(OP,g)
        assert r.response.action=='HOLD' and r.response.reason_code=='integration_analysis_timeout'
        assert not Pilot(tmp_path,bridge=b,explicit_modes=True).issue_review(r,NEW)['may_submit']
    asyncio.run(run())


def test_integrated_api_proxy_flow(addon,monkeypatch):
    async def run():
        b,g=setup(addon.state)
        from security_engine.storage.admin import AdminStore
        from security_engine.api.admin import create_app
        database=f'sqlite:///{addon.state/"browser.sqlite3"}'
        AdminStore(database,create_schema=True).close()
        admin=create_app(database,addon.token.ljust(32,'x'),dashboard_dir=BASE.parent/'dashboard/dist'); install_dashboard(admin,addon.state)
        app=FastAPI(); install_live_pilot(app,addon.state,addon.token,bridge=b,explicit_modes=True);install_ui_preflight(app,'a'*64);install_dashboard(app,addon.state)
        actual=httpx.AsyncClient
        async with actual(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1:28882') as c:
            async def submit(r,chat=None):
                f=flow();f.request.path=CONVERSATION;f.request.raw_content=envelope(r['approved_prompt'],chat)
                addon.requestheaders(f)
                with monkeypatch.context() as m:
                    m.setattr(httpx,'AsyncClient',lambda **kw:actual(transport=httpx.ASGITransport(app=app),**kw))
                    await addon.request(f)
                assert f.response is None, f.response
                assert f.metadata['n2sf_browser_event']['request_id']==r['request_id']
                from types import SimpleNamespace
                f.response=SimpleNamespace(status_code=200,headers={'content-type':'text/event-stream'},stream=False)
                addon.responseheaders(f);assert f.response.stream
                addon.response(f)
            a=await preflight(c,OP,NEW); assert a['action']=='ALLOW' and a['may_submit']
            assert (await c.post('/ui-preflight',json={'prompt':OTHER_OP,'scope':NEW},headers=HEADERS)).status_code==429
            await submit(a)
            assert (await c.post('/ui-preflight',json={'bind_scope':FOLLOW,'root_grant':a['grant_id']},headers=HEADERS)).json()=={'bound':True}
            # Second turn references a distinct system so the redacted public remainder remains safe.
            other_mix=OTHER_OP+' '+IP
            # Use the actual analyzer for a second independently named input.
            original=b.analyze; op=mock_candidates(OTHER_OP,OTHER,'operation')
            attr={'subject':'솔바람장치','predicate':'ip_address','value':'192.0.2.99','evidence':IP,'polarity':'positive','certainty':'certain','is_hypothetical':False}
            b.analyze=extractor({OTHER_OP:op,other_mix:{'entities':op['entities']+[{'name':'솔바람장치','type':'device'}],'relations':op['relations'],'attributes':[attr]}})
            m=await preflight(c,other_mix,FOLLOW);assert m['action']=='MASK' and m['approved_prompt']==OTHER_OP,m
            await submit(m,CHAT); b.analyze=original
            blocked=await preflight(c,SCHED,FOLLOW); assert blocked['action']=='BLOCK' and not blocked['may_submit']
            hold=await preflight(c,'미확인 문장',FOLLOW);assert hold['action']=='HOLD' and not hold['may_submit']
            assert len(b.journal.history(b.policy_hash))==2
            items=(await c.get('/integration/api')).json()['items']; assert len(items)==4
            byid={i['request_id']:i for i in items}
            for r in (a,m): assert byid[r['request_id']]['network'][-1]['outcome']=='UPSTREAM_RESPONDED'
            assert not byid[blocked['request_id']]['network']
            async with actual(transport=httpx.ASGITransport(app=admin),base_url='http://127.0.0.1:28883') as admin_client:
                rows=(await admin_client.get('/api/console/requests')).json()['items']
                assert {r['request_id'] for r in rows}==set(byid)
                assert (await admin_client.get('/api/overview')).json()['decisions']['BLOCK']==1
                for result in (a,m,blocked,hold):
                    d=(await admin_client.get('/api/console/requests/'+result['request_id'])).json()
                    assert d['decisions'][0]['action']==result['action']
                    assert d['exposure']['confirmed']==0
                    assert '192.0.2.99' not in json.dumps(d,ensure_ascii=False)
                    assert d['browser_audit']['history_basis']=='possible_exposures_hypothetical'
                    if result['action']=='MASK': assert d['analyses'][0]['variant']=='masked'
                    if result['action']=='BLOCK':
                        assert not d['transmission_events'] and d['browser_audit']['transmission_status']=='NOT_FORWARDED'
                        assert d['browser_audit']['graph']['status']=='block'
                assert (await admin_client.get('/integration')).headers['location']=='/'
                html=(await admin_client.get('/')).text
                assert '<title>Aegis 정보흐름 관제</title>' in html and 'index-BdaPIyKq.js' in html
                logo = await admin_client.get('/assets/aegis.png')
                assert logo.status_code == 200 and logo.headers['content-type'] == 'image/png'
                assert '/assets/protection-alert.js' in html
                script = await admin_client.get('/assets/protection-alert.js')
                assert script.status_code == 200 and '/api/protection/alerts' in script.text
                assert (await admin_client.get('/api/protection/alerts')).json() == {'active':None, 'recent':[]}
    asyncio.run(run())


def test_runtime_requires_explicit_mode(tmp_path):
    b,g=setup(tmp_path)
    p=Pilot(tmp_path,bridge=b,explicit_modes=True)
    from pilot_contract import ALLOW
    assert p.issue(ALLOW) is None
    (tmp_path/INTEGRATION_MARKER).unlink()
    assert p.issue(ALLOW) is None
    assert p.authorize(envelope(OP),'conversation')=='pilot_no_grant'
    (tmp_path/MOCK_MARKER).write_text(g)
    assert p.issue(ALLOW)['may_submit']


@pytest.mark.parametrize('mode',['match','failure'])
def test_integrated_hybrid(tmp_path,mode):
    from test_track_b_hybrid import semantic_factory
    from pilot_contract import HYBRID_MARKER
    async def run():
        b,g=setup(tmp_path)
        factory,calls=semantic_factory(mode)
        b.semantic_client_factory=factory
        (tmp_path/HYBRID_MARKER).write_text(g)
        a=await b.evaluate(OP,g); assert a.response.action=='ALLOW',a.evidence
        b.release(a)
        c=await b.evaluate(SCHED,g); assert c.response.action=='BLOCK',c.evidence
        assert len(calls)==1 and c.evidence['graph']['hybrid']['status']=='evaluated'
        assert c.evidence['graph']['status']=='block'
    asyncio.run(run())


def test_integrated_switch_requires_attestation(tmp_path):
    import subprocess
    root=BASE.parent
    state=tmp_path/'.local/state/n2sf-browser'/hashlib.sha256(os.fsencode(root)).hexdigest()[:16]
    state.mkdir(parents=True); (state/'ui-preflight.token').write_text('a'*64)
    cmd=[sys.executable,str(BASE/'pilot_switch.py')]; env={**os.environ,'HOME':str(tmp_path)}
    def run(*args): return subprocess.run(cmd+list(args),env=env,capture_output=True,text=True)
    assert run('enable','--synthetic-only','--track-b').returncode!=0
    args=('enable','--synthetic-only','--track-b','--accept-synthetic-external-policy','--allow-followups')
    assert run(*args).returncode==0
    first=epoch(state); assert first
    assert run(*args).returncode==0 and epoch(state)==first
    assert run('enable','--synthetic-only','--mock-fixtures').returncode!=0
    assert run('disable').returncode==0 and epoch(state) is None


def test_legacy_browser_row_read_without_inventing_evidence(tmp_path):
    from integration_dashboard import BrowserAuditView
    from security_engine.storage.admin import AdminStore
    from datetime import date, datetime
    import sqlite3
    async def run():
        bridge,g=setup(tmp_path)
        r=await bridge.evaluate(IP,g)
        assert r.response.action=='BLOCK'
        with sqlite3.connect(bridge.journal.path) as db:
            data=json.loads(db.execute('SELECT details FROM decisions WHERE id=?',(r.request_id,)).fetchone()[0])
            for key in ('classification','statement_predicates'): data['original'].pop(key,None)
            db.execute('UPDATE decisions SET details=? WHERE id=?',(json.dumps(data),r.request_id))
        store=AdminStore(f'sqlite:///{tmp_path/"base.sqlite3"}',create_schema=True)
        view=BrowserAuditView(store,tmp_path)
        assert view.list_requests(action='BLOCK')['total']==1
        assert view.list_requests(action='ALLOW')['total']==0
        from integration_dashboard import SEOUL
        day=datetime.now(SEOUL).date()
        assert len(view.console_rows(day,r.request_id))==1
        assert not view.console_rows(date(2000,1,1),'')
        detail=view.console_detail(r.request_id)
        assert detail['qwen_analysis']['classification']['evidence']==[]
        assert detail['analyses']==[] and detail['transmission_events']==[]
        assert detail['exposure']['confirmed']==0
        assert detail['browser_audit']['transmission_status']=='NOT_FORWARDED'
        store.close()
    asyncio.run(run())
