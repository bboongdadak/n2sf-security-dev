"""Opt-in synthetic continuation, same document and per-turn exact grants.
No real ChatGPT is contacted. UI route continuity is not upstream identity proof.
"""
import hashlib
import json
from uuid import UUID
from pathlib import Path
import pytest
from test_live_pilot import pilot, raw, prep, conv
from test_proxy import addon
from pilot_contract import ALLOW, MASK, MASKED, MARKER, FOLLOWUP_MARKER
from provider import MODERN_ROOT

DOC='12345678-1234-1234-1234-123456789012'
CLIENT='4:'+DOC
OTHER='5:'+DOC
CHAT='22222222-2222-2222-2222-222222222222'
CHAT2='33333333-3333-3333-3333-333333333333'
PARENT='44444444-4444-4444-4444-444444444444'

def scope(chat='new',client=CLIENT): return {'client':client,'chat_id':chat}
def enable(pilot): (pilot.state/FOLLOWUP_MARKER).write_text((pilot.state/MARKER).read_text())
def turn(text,idx,chat=None):
    d=conv(text); d['messages'][0]['id']=str(UUID(int=idx))
    d['parent_message_id']=MODERN_ROOT if chat is None else PARENT
    if chat is not None: d['conversation_id']=chat
    return d

def prepare(d): return {k:v for k,v in d.items() if k!='messages'}
def root_release(pilot,client=CLIENT,bind=True):
    r=pilot.issue(ALLOW,scope(client=client));assert r['may_submit']
    assert pilot.authorize(raw(turn(ALLOW,1)), 'conversation')=='pilot_allow_authorized'
    if bind: assert pilot.bind_scope(scope(CHAT,client),r['grant_id'])
    return r['grant_id']

def test_continuation_multiple_turns(pilot):
    enable(pilot);root_release(pilot)
    for idx,src,out,action in [(2,MASK,MASKED,'mask'),(3,ALLOW,ALLOW,'allow'),(4,MASK,MASKED,'mask')]:
        assert pilot.issue(src,scope(CHAT))['may_submit']
        req=turn(out,idx,CHAT)
        assert pilot.authorize(raw(prepare(req)),'prepare')=='pilot_prepare_authorized'
        assert pilot.authorize(raw(req),'conversation')==f'pilot_{action}_authorized'
        assert pilot.authorize(raw(req),'conversation')=='pilot_no_grant'
        assert pilot.authorize(raw(prepare(req)),'prepare')=='pilot_prepare_authorized'

@pytest.mark.parametrize('phase',['prepare','conversation'])
def test_existing_chat_denied_by_default(pilot,phase):
    assert pilot.issue(ALLOW)['may_submit']
    d=turn(ALLOW,2,CHAT); d=prepare(d) if phase=='prepare' else d
    assert pilot.authorize(raw(d),phase)=='pilot_request_unverified'

def test_existing_chat_without_root(pilot):
    enable(pilot)
    assert pilot.issue(ALLOW,scope(CHAT))['reason_code']=='pilot_chat_scope_unverified'
    assert pilot.authorize(raw(prepare(turn(ALLOW,1,CHAT))),'prepare')=='pilot_request_unverified'

def test_different_document_denied(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(ALLOW,scope(CHAT,OTHER))['reason_code']=='pilot_chat_scope_unverified'
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']

def test_bound_chat_cannot_switch(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(turn(ALLOW,2,CHAT)),'conversation')=='pilot_allow_authorized'
    assert pilot.issue(ALLOW,scope(CHAT2))['reason_code']=='pilot_chat_scope_unverified'
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(turn(ALLOW,3,CHAT2)),'conversation')=='pilot_request_unverified'
    assert pilot.grant is None

def test_original_mask_never_forwarded(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(MASK,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(turn(MASK,2,CHAT)),'conversation')=='pilot_request_unverified'
    assert pilot.grant is None

def test_replay_old_message_with_new_grant(pilot):
    enable(pilot);root_release(pilot)
    d=turn(ALLOW,2,CHAT)
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(d),'conversation')=='pilot_allow_authorized'
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(d),'conversation')=='pilot_request_unverified'

def test_speculative_prepare_does_not_poison_other_grant(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(MASK,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(prepare(turn(ALLOW,2,CHAT2))),'prepare')=='pilot_request_unverified'
    assert pilot.authorize(raw(prepare(turn(ALLOW,3))),'prepare')=='pilot_prepare_authorized'
    assert pilot.authorize(raw(turn(MASKED,4,CHAT)),'conversation')=='pilot_mask_authorized'

def test_generation_reset(pilot):
    enable(pilot);root_release(pilot)
    (pilot.state/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('b'*32))
    enable(pilot)
    assert pilot.issue(ALLOW,scope(CHAT))['reason_code']=='pilot_chat_scope_unverified'

def test_bound_chat_survives_idle_time(pilot):
    now=[1];pilot.clock=lambda:now[0]
    enable(pilot);root_release(pilot);now[0]=902
    assert pilot.issue(ALLOW,scope(CHAT,OTHER))['reason_code']=='pilot_chat_scope_unverified'
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(turn(ALLOW,2,CHAT)),'conversation')=='pilot_allow_authorized'

def test_followup_flag_removed(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    (pilot.state/FOLLOWUP_MARKER).unlink()
    assert pilot.authorize(raw(turn(ALLOW,2,CHAT)),'conversation')=='pilot_request_unverified'

def test_nonfixture_never_granted(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue('unregistered',scope(CHAT)) is None
    assert pilot.authorize(raw(turn('unregistered',2,CHAT)),'conversation')=='pilot_no_grant'

def test_followup_context_mismatch(pilot):
    enable(pilot);root_release(pilot)
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']
    d=turn(ALLOW,2,CHAT)
    assert pilot.authorize(raw(prepare(d)),'prepare')=='pilot_prepare_authorized'
    d['parent_message_id']=str(UUID(int=8))
    assert pilot.authorize(raw(d),'conversation')=='pilot_request_unverified'


def test_headers_are_not_completion(addon):
    from test_proxy import flow
    from types import SimpleNamespace
    f=flow();f.metadata['n2sf_browser_event']={'request_id':'test','destination':'chatgpt.com','action':'ALLOW','reason_code':'pilot_allow_authorized'}
    f.response=SimpleNamespace(headers={'content-type':'text/event-stream'},status_code=200,stream=False)
    addon.responseheaders(f)
    assert f.response.stream
    addon.error(f)
    rows=[json.loads(x) for x in (addon.state/'proxy-events.jsonl').read_text().splitlines()]
    assert [r['outcome'] for r in rows]==['UPSTREAM_HEADERS','UPSTREAM_UNCONFIRMED']


@pytest.mark.parametrize('body,encoding,complete', [
    (b'data: [DONE]\n\n','identity',True),
    (b'data: {"text":"private"}\r\n\r\ndata:[DONE]\r\n\r\n','identity',True),
    (b'data: {"text":"[DONE]"}\n\n','identity',False),
    (b'data: private\ndata: [DONE]\n\n','identity',False),
    (b'data: [DONE]\n','identity',False),
    (b'data: [DONE]\n\n','gzip',False),
])
def test_disconnect_after_stream_end(addon,body,encoding,complete):
    from test_proxy import flow
    from types import SimpleNamespace
    f=flow()
    f.metadata['n2sf_browser_event']=dict(stage='conversation',request_id='test',action='ALLOW')
    f.response=SimpleNamespace(headers={'content-type':'text/event-stream; charset=utf-8',
                                       'content-encoding':encoding},status_code=200)
    addon.responseheaders(f)
    stream=f.response.stream
    if encoding=='identity':
        for byte in body:
            chunk=bytes([byte])
            assert stream(chunk)==chunk
    else:
        assert stream is True
    addon.error(f)
    log=(addon.state/'proxy-events.jsonl').read_text()
    assert 'private' not in log and '[DONE]' not in log
    rows=[json.loads(line) for line in log.splitlines()]
    assert len(rows)==2 and rows[0]['outcome']=='UPSTREAM_HEADERS'
    if complete:
        assert rows[-1]['outcome']=='UPSTREAM_RESPONDED' and rows[-1]['status']==200
        assert rows[-1]['stream_complete'] and rows[-1]['transport_interrupted']
    else:
        assert rows[-1]['outcome']=='UPSTREAM_UNCONFIRMED'


def test_scope_registration_before_next_typing_prepare(pilot):
    enable(pilot)
    assert not pilot.bind_scope(scope(CHAT),'a'*32)
    grant=root_release(pilot,bind=False)
    assert not pilot.bind_scope(scope(CHAT,OTHER),grant)
    assert not pilot.bind_scope(scope(CHAT),'a'*32)
    assert not pilot.issue(ALLOW,scope(CHAT))['may_submit']
    assert pilot.bind_scope(scope(CHAT),grant)
    assert not pilot.bind_scope(scope(CHAT2),grant)
    d=turn(MASKED,2,CHAT)
    assert pilot.authorize(raw(prepare(d)),'prepare')=='pilot_prepare_authorized'
    assert pilot.issue(MASK,scope(CHAT))['may_submit']
    assert pilot.authorize(raw(d),'conversation')=='pilot_mask_authorized'


def test_ui_and_proxy_authenticated_followups(pilot):
    import asyncio, httpx
    from fastapi import FastAPI
    from ui_preflight import install_ui_preflight
    from live_pilot import install_live_pilot
    async def run():
        enable(pilot); app=FastAPI(); install_live_pilot(app,pilot.state,'proxy-secret'); install_ui_preflight(app,'a'*64)
        uh={'Origin':'chrome-extension://'+'a'*32,'X-N2SF-UI-Token':'a'*64}
        ph={'Content-Type':'application/json','X-N2SF-Proxy-Token':'proxy-secret','X-N2SF-Pilot-Phase':'conversation'}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1') as c:
            res=await c.post('/ui-preflight',json={'prompt':ALLOW,'scope':scope()},headers=uh)
            assert res.json()['track_followups'] is True
            assert (await c.post('/ui-release',content=raw(turn(ALLOW,1)),headers=ph)).json()['reason_code']=='pilot_allow_authorized'
            assert (await c.post('/ui-preflight',json={'bind_scope':scope(CHAT),'root_grant':res.json()['grant_id']},headers=uh)).json()=={'bound':True}
            assert (await c.post('/ui-preflight',json={'prompt':MASK,'scope':scope(CHAT)},headers=uh)).json()['approved_prompt']==MASKED
            res=await c.post('/ui-release',content=raw(turn(MASKED,2,CHAT)),headers=ph)
            assert res.status_code==200 and res.json()['reason_code']=='pilot_mask_authorized'
            assert (await c.post('/ui-release',content=raw(turn(MASKED,2,CHAT)),headers=ph)).status_code==403
            assert (await c.post('/ui-preflight',json={'prompt':ALLOW,'scope':scope(CHAT2)},headers=uh)).json()['reason_code']=='pilot_chat_scope_unverified'
    asyncio.run(run())


def test_chromium_compact_document_id(pilot):
    enable(pilot); client='4:'+'a'*32
    root_release(pilot,client)
    assert pilot.issue(MASK,scope(CHAT,client))['may_submit']
    assert pilot.authorize(raw(turn(MASKED,2,CHAT)),'conversation')=='pilot_mask_authorized'


def test_scope_diagnostics_preserve_registration(pilot):
    now=[0]
    pilot.clock=lambda:now[0]
    enable(pilot)
    grant=root_release(pilot,bind=False)
    assert pilot.issue(ALLOW,scope(CHAT))['scope_detail']=='scope_binding_pending'
    assert pilot.bind_scope(scope(CHAT),grant)
    for chat,client,detail in [
        (CHAT,OTHER,'scope_document_changed'),
        (CHAT2,CLIENT,'scope_chat_mismatch'),
        (CHAT2,OTHER,'scope_chat_unregistered'),
    ]:
        result=pilot.issue(ALLOW,scope(chat,client))
        assert result['action']=='HOLD' and not result['may_submit']
        assert result['reason_code']=='pilot_chat_scope_unverified'
        assert result['scope_detail']==detail
        assert pilot.grant is None
    assert pilot.issue(ALLOW,scope(CHAT))['may_submit']


def test_pending_chat_registration_timeout(pilot):
    now=[0]
    pilot.clock=lambda:now[0]
    enable(pilot)
    grant=root_release(pilot,bind=False)
    now[0]=91
    assert not pilot.bind_scope(scope(CHAT),grant)
    assert pilot.issue(ALLOW,scope(CHAT))['scope_detail']=='scope_binding_timeout'
    assert pilot.grant is None
