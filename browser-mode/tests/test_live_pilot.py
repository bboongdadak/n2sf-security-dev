import hashlib
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from live_pilot import Pilot
from pilot_contract import ALLOW, MASK, MASKED, MARKER


def raw(d): return json.dumps(d,ensure_ascii=False).encode()
def prep():
    return {'action':'next','model':'auto','parent_message_id':'12345678-1234-1234-1234-123456789012','timezone':'Asia/Seoul','timezone_offset_min':-540,'client_prepare_state':'ready','is_do_not_remember':False}
def conv(text):
    return {**prep(),'messages':[{'id':'11111111-1111-1111-1111-111111111111','author':{'role':'user','metadata':{},'name':None},'content':{'content_type':'text','parts':[text]},'metadata':{},'recipient':'all','status':'finished_successfully','channel':None,'weight':1}]}


def web_turn(text):
    # Field names and types from the protected web session. All values are synthetic.
    common = dict(prep(), parent_message_id='client-created-root', conversation_origin='web',
                  is_merged_picker=True, service_tier='default', thinking_effort='high',
                  local_function_names=['demo'], supported_encodings=['v1'],
                  client_contextual_info=dict(supports_precise_location_deferral=True,
                      app_name='web', app_surface='chat', supported_beacon_actions=['one'],
                      has_web_push_capabilities=True, web_push_notification_permission='default'))
    prepare = dict(common, client_prepare_dispatch='auto', client_prepare_source='editor',
                   client_prepare_draft_length=len(text))
    message = conv(text)['messages'][0]
    message.update(create_time=1.5, end_turn=None, update_time=None,
                   metadata={'automation_creation_attribution':{'origin':'demo','flow_id':'flow'}})
    send = dict(common, turn_attribution={'turn_trigger':'submit'}, messages=[message],
                model_selection=dict(picker='web', group_id='test', model='auto',
                                     thinking_effort='high', service_tier='default'),
                genui_state_snapshots=[])
    send['client_contextual_info'] = dict(common['client_contextual_info'], supported_beacon_actions=['one','two'])
    return prepare, send


@pytest.fixture
def pilot(tmp_path):
    (tmp_path/'ui-preflight.token').write_text('a'*64)
    (tmp_path/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('a'*32))
    return Pilot(tmp_path)
@pytest.mark.parametrize('source,target,action',[(ALLOW,ALLOW,'allow'),(MASK,MASKED,'mask')])
def test_release(pilot,source,target,action):
    assert pilot.issue(source)['approved_prompt']==target
    assert pilot.authorize(raw(prep()),'prepare')=='pilot_prepare_authorized'
    assert pilot.authorize(raw(conv(target)),'conversation')=='pilot_'+action+'_authorized'
    assert pilot.authorize(raw(conv(target)),'conversation')=='pilot_no_grant'


@pytest.mark.parametrize('render', ['markdown', 'plain_text', 'text'])
def test_pasted_text_keeps_exact_approval(pilot, render):
    prepare, send = web_turn(ALLOW)
    send['messages'][0]['metadata']['serialization_metadata'] = {'render_format':render}
    assert pilot.issue(ALLOW)['may_submit']
    assert pilot.authorize(raw(prepare), 'prepare') == 'pilot_prepare_authorized'
    assert pilot.authorize(raw(send), 'conversation') == 'pilot_allow_authorized'
    assert pilot.authorize(raw(send), 'conversation') == 'pilot_no_grant'


@pytest.mark.parametrize('metadata', [
    {}, None, {'render_format':42}, {'render_format':'unknown'}, {'render_format':'arbitrary text'},
    {'render_format':'markdown', 'content':'extra'},
])
def test_paste_hint_cannot_carry_other_content(pilot, metadata):
    _, send = web_turn(ALLOW)
    send['messages'][0]['metadata']['serialization_metadata'] = metadata
    assert pilot.issue(ALLOW)['may_submit']
    assert pilot.authorize(raw(send), 'conversation') == 'pilot_request_unverified'
    assert pilot.last_release_detail == 'unsupported_modern_shape'


def test_markdown_does_not_authorize_different_text(pilot):
    _, send = web_turn('**'+ALLOW+'**')
    send['messages'][0]['metadata']['serialization_metadata'] = {'render_format':'markdown'}
    assert pilot.issue(ALLOW)['may_submit']
    assert pilot.authorize(raw(send), 'conversation') == 'pilot_request_unverified'
    assert pilot.last_release_detail == 'pilot_text_mismatch'


@pytest.mark.parametrize('mutation', ['draft_body','draft_bool','draft_negative','message_in_prepare',
                                      'unapproved_text','selection_extra','selection_text','location',
                                      'wrong_type','second_part','replay'])
def test_web_settings_do_not_authorize_extra_content(pilot, mutation):
    a,b=web_turn(ALLOW)
    assert pilot.issue(ALLOW)['may_submit']
    if mutation=='draft_body': a['client_prepare_draft_length']='another prompt'
    if mutation=='draft_bool': a['client_prepare_draft_length']=True
    if mutation=='draft_negative': a['client_prepare_draft_length']=-1
    if mutation=='message_in_prepare': a['messages']=b['messages']
    if mutation.startswith('draft_') or mutation=='message_in_prepare':
        assert pilot.authorize(raw(a),'prepare')=='pilot_request_unverified'
        return
    assert pilot.authorize(raw(a),'prepare')=='pilot_prepare_authorized'
    if mutation=='unapproved_text': b['messages'][0]['content']['parts']=['another prompt']
    if mutation=='selection_extra': b['model_selection']['prompt']='hidden'
    if mutation=='selection_text': b['model_selection']['picker']='another prompt'
    if mutation=='location': b['client_contextual_info']['location']={'lat':1}
    if mutation=='wrong_type': b['is_merged_picker']=1
    if mutation=='second_part': b['messages'][0]['content']['parts'].append('another prompt')
    if mutation=='replay':
        assert pilot.authorize(raw(b),'conversation')=='pilot_allow_authorized'
        assert pilot.authorize(raw(b),'conversation')=='pilot_no_grant'
    else:
        assert pilot.authorize(raw(b),'conversation')=='pilot_request_unverified'
    assert pilot.grant is None


@pytest.mark.parametrize('mutation',['changed_text','original_mask','extra_field','metadata_prose','wrong_parent','extra_message','rotated_token','disabled','expired','bad_json'])
def test_fail_closed(pilot,mutation):
    assert pilot.issue(MASK)['may_submit']
    if mutation!='no_prepare':assert pilot.authorize(raw(prep()),'prepare')=='pilot_prepare_authorized'
    d=conv(MASKED)
    if mutation=='changed_text':d['messages'][0]['content']['parts']=['unapproved']
    if mutation=='original_mask':d['messages'][0]['content']['parts']=[MASK]
    if mutation=='extra_field':d['unexpected']='secret'
    if mutation=='metadata_prose':d['messages'][0]['recipient']='unverified free text'
    if mutation=='wrong_parent':d['parent_message_id']='22222222-2222-2222-2222-222222222222'
    if mutation=='extra_message':d['messages'].append(d['messages'][0])
    if mutation=='rotated_token':(pilot.state/'ui-preflight.token').write_text('b'*64)
    if mutation=='disabled':(pilot.state/MARKER).unlink()
    if mutation=='expired':pilot.grant['expires']=0
    if mutation=='duplicate_prepare':assert pilot.authorize(raw(prep()),'prepare')=='pilot_request_unverified'
    result=pilot.authorize(b'{' if mutation=='bad_json' else raw(d),'conversation')
    assert result in ('pilot_request_unverified','pilot_no_grant')
    assert pilot.grant is None

def test_disabled(pilot):
    (pilot.state/MARKER).unlink()
    assert pilot.issue(ALLOW) is None

def test_unknown(pilot):
    assert pilot.issue('unregistered') is None
    assert pilot.grant is None

def test_busy(pilot):
    pilot.issue(ALLOW)
    assert pilot.issue(MASK)['may_submit'] is False

def test_prepare_no_prompt(pilot):
    pilot.issue(ALLOW)
    d=prep();d['messages']=[]
    assert pilot.authorize(raw(d),'prepare')=='pilot_request_unverified'


def test_endpoint_authentication(pilot):
    import asyncio
    import httpx
    from fastapi import FastAPI
    from live_pilot import install_live_pilot
    async def run():
        app=FastAPI()
        install_live_pilot(app,pilot.state,'proxy-test-secret')
        app.state.live_pilot.issue(ALLOW)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1') as c:
            h={'Content-Type':'application/json','X-N2SF-Pilot-Phase':'prepare'}
            r=await c.post('/ui-release',content=raw(prep()),headers=h)
            assert r.status_code==401
            h['X-N2SF-Proxy-Token']='proxy-test-secret'
            r=await c.post('/ui-release',content=raw(prep()),headers=h)
            assert r.status_code==200 and r.json()['reason_code']=='pilot_prepare_authorized'
            h['X-N2SF-Pilot-Phase']='conversation'
            r=await c.post('/ui-release',content=raw(conv(ALLOW)),headers=h)
            assert r.status_code==200 and r.json()['reason_code']=='pilot_allow_authorized'
            assert (await c.post('/ui-release',content=raw(conv(ALLOW)),headers=h)).status_code==403
    asyncio.run(run())


# Real addon hooks with a mocked HTTP transport to the authenticated ASGI
# decision endpoint. No upstream service or real browser is contacted.
from test_proxy import addon, flow

@pytest.mark.parametrize('action',['ALLOW','MASK','tamper','audit_failure','no_grant'])
def test_proxy_pilot(addon, monkeypatch, action):
    import asyncio
    import httpx
    from fastapi import FastAPI
    from live_pilot import install_live_pilot
    from pilot_contract import PREPARE, CONVERSATION
    (addon.state/'ui-preflight.token').write_text('a'*64)
    (addon.state/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('a'*32))
    app=FastAPI();install_live_pilot(app,addon.state,addon.token)
    if action!='no_grant':app.state.live_pilot.issue(ALLOW if action=='ALLOW' else MASK)
    client_class=httpx.AsyncClient
    monkeypatch.setattr(httpx,'AsyncClient',lambda **kw:client_class(transport=httpx.ASGITransport(app=app),**kw))
    async def run():
        a=flow();a.request.path=PREPARE;a.request.raw_content=raw(prep())
        addon.requestheaders(a);await addon.request(a)
        assert a.response is None
        if action=='no_grant':
            f=flow();f.request.path=CONVERSATION;f.request.raw_content=raw(conv(ALLOW))
            addon.requestheaders(f);await addon.request(f)
            assert f.response.status_code==403
            return
        f=flow();f.request.path=CONVERSATION
        text=ALLOW if action=='ALLOW' else MASK if action=='tamper' else MASKED
        f.request.raw_content=raw(conv(text));before=f.request.raw_content
        if action=='audit_failure':addon.record=lambda **kw:False
        addon.requestheaders(f);await addon.request(f)
        if action in ('tamper','audit_failure'):
            assert f.response.status_code==403
            if action=='tamper':
                log=(addon.state/'proxy-events.jsonl').read_text()
                event=json.loads(log.splitlines()[-1])
                assert event['stage']=='conversation' and event['local_status']==403
                assert event['detail_code']=='pilot_text_mismatch' and text not in log
                assert 'detail_code' not in json.loads(f.response.content)
        else:
            assert f.response is None and f.request.raw_content==before
            assert f.metadata['n2sf_browser_event']['reason_code']=='pilot_'+action.lower()+'_authorized'
            from types import SimpleNamespace
            f.response=SimpleNamespace(status_code=403,headers={})
            addon.responseheaders(f)
            addon.response(f)
            events=[json.loads(line) for line in (addon.state/'proxy-events.jsonl').read_text().splitlines()]
            assert [e['outcome'] for e in events[-3:]]==['RELEASE_AUTHORIZED','UPSTREAM_HEADERS','UPSTREAM_RESPONDED']
            for event in events[-2:]:
                assert event['stage']=='conversation' and event['status']==403
                assert 'local_status' not in event and 'detail_code' not in event
        assert app.state.live_pilot.grant is None
    asyncio.run(run())


@pytest.mark.parametrize('phase,detail',[
    ('prepare','pilot_prepare_shape'), ('conversation','unsupported_modern_shape')
])
def test_shape_rejection_diagnostics(addon,monkeypatch,phase,detail):
    import asyncio
    import httpx
    from fastapi import FastAPI
    from live_pilot import install_live_pilot
    from pilot_contract import PREPARE, CONVERSATION
    (addon.state/'ui-preflight.token').write_text('a'*64)
    (addon.state/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('a'*32))
    app=FastAPI()
    install_live_pilot(app,addon.state,addon.token)
    client=httpx.AsyncClient
    monkeypatch.setattr(httpx,'AsyncClient',lambda **kw:client(transport=httpx.ASGITransport(app=app),**kw))
    payload=prep() if phase=='prepare' else conv(ALLOW)
    payload['unreviewed_option']='unlogged-sensitive-value'
    path=addon.state/'conversation-schema.jsonl'
    for enabled in (False,True):
        addon.route_logging=enabled
        if phase=='conversation':
            assert app.state.live_pilot.issue(ALLOW)['may_submit']
        f=flow()
        f.request.path=PREPARE if phase=='prepare' else CONVERSATION
        f.request.raw_content=raw(payload)
        asyncio.run(addon.request(f))
        assert f.response.status_code==403 and path.exists()==enabled
    entry=json.loads(path.read_text())
    assert entry['phase']==phase and entry['reason']==detail
    assert entry['schema']['unreviewed_option']=='str'
    for value in (ALLOW,payload['unreviewed_option'],payload['parent_message_id']):
        assert value not in json.dumps(entry,ensure_ascii=False)


def test_local_release_connection_failure(addon,monkeypatch):
    import asyncio
    import httpx
    from pilot_contract import CONVERSATION
    def unavailable(request):
        raise httpx.ConnectError('local test',request=request)
    original=httpx.AsyncClient
    monkeypatch.setattr(httpx,'AsyncClient',lambda **kw:original(transport=httpx.MockTransport(unavailable),**kw))
    f=flow()
    f.request.path=CONVERSATION
    f.request.raw_content=raw(conv(ALLOW))
    asyncio.run(addon.pilot_release(f,'local-test','conversation'))
    assert f.response.status_code==503 and not f.metadata
    event=json.loads((addon.state/'proxy-events.jsonl').read_text())
    assert event['reason_code']=='release_service_unavailable'
    assert event['outcome']=='NOT_FORWARDED' and event['local_status']==503
    assert 'status' not in event


def test_sentinel_remains_blocked(addon):
    import asyncio
    (addon.state/'ui-preflight.token').write_text('a'*64)
    (addon.state/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('a'*32))
    (addon.state/'route-diagnostics.enabled').touch()
    f=flow();f.request.path='/backend-api/sentinel/chat-requirements/prepare'
    f.request.raw_content=raw({'trial':'synthetic'})
    addon.requestheaders(f);asyncio.run(addon.request(f))
    assert f.response.status_code==403
    log=(addon.state/'conversation-schema.jsonl').read_text()
    assert 'sentinel_prepare' in log and 'synthetic' not in log


def test_reenable_revokes_grant(pilot):
    pilot.issue(ALLOW)
    (pilot.state/MARKER).write_text(hashlib.sha256(b'a'*64).hexdigest()+':'+('b'*32))
    assert pilot.authorize(raw(conv(ALLOW)),'conversation')=='pilot_no_grant'


@pytest.mark.parametrize('order',['prepare_first','conversation_first','prepare_twice','prepare_after','root_marker'])
def test_async_fresh_chat(pilot,order):
    a,b=prep(),conv(ALLOW)
    if order=='root_marker':
        a['parent_message_id']=b['parent_message_id']='client-created-root'
    if order=='prepare_first':
        assert pilot.authorize(raw(a),'prepare')=='pilot_prepare_authorized'
        assert pilot.grant is None
    assert pilot.issue(ALLOW)['may_submit']
    if order in ('prepare_twice','root_marker'):
        assert pilot.authorize(raw(a),'prepare')=='pilot_prepare_authorized'
        assert pilot.authorize(raw(a),'prepare')=='pilot_prepare_authorized'
    assert pilot.authorize(raw(b),'conversation')=='pilot_allow_authorized'
    if order=='prepare_after':
        assert pilot.authorize(raw(a),'prepare')=='pilot_prepare_authorized'
    assert pilot.grant is None
    assert pilot.authorize(raw(b),'conversation')=='pilot_no_grant'

@pytest.mark.parametrize('field,value',[('parent_message_id','x'*19),('parent_message_id','a'*36),('conversation_id','11111111-1111-1111-1111-111111111111')])
def test_unknown_ids_still_denied(pilot,field,value):
    pilot.issue(ALLOW); d=conv(ALLOW); d[field]=value
    assert pilot.authorize(raw(d),'conversation')=='pilot_request_unverified'
    assert pilot.grant is None


def test_invalid_background_prepare_keeps_grant(pilot):
    pilot.issue(ALLOW)
    d=prep();d['messages']=[]
    assert pilot.authorize(raw(d),'prepare')=='pilot_request_unverified'
    assert pilot.grant is not None
    assert pilot.authorize(raw(conv(ALLOW)),'conversation')=='pilot_allow_authorized'

@pytest.mark.parametrize('value,allowed', [({'p':'synthetic-proof_123=='},True),({'p':'x','prompt':'secret'},False),({'p':'한글'},False),({'p':[]},False),({'p':'x'*8193},False)])
def test_explicit_session_control(addon,value,allowed):
    import asyncio
    from pilot_contract import SESSION_MARKER, SENTINEL_PREPARE
    (addon.state/'ui-preflight.token').write_text('a'*64)
    generation=hashlib.sha256(b'a'*64).hexdigest()+':'+('a'*32)
    (addon.state/MARKER).write_text(generation)
    (addon.state/SESSION_MARKER).write_text(generation)
    f=flow();f.request.path=SENTINEL_PREPARE;f.request.raw_content=raw(value);before=f.request.raw_content
    addon.requestheaders(f);asyncio.run(addon.request(f))
    assert (f.response is None)==allowed
    assert f.request.raw_content==before
    if allowed: assert f.metadata['n2sf_browser_event']['reason_code']=='pilot_opaque_session_control'
    assert 'synthetic-proof' not in (addon.state/'proxy-events.jsonl').read_text()


def test_prepare_disabled(pilot):
    (pilot.state/MARKER).unlink()
    assert pilot.authorize(raw(prep()),'prepare')=='pilot_no_grant'


def test_ui_cancel_exact_grant(pilot):
    g=pilot.issue(ALLOW)['grant_id']
    assert not pilot.cancel('b'*32)
    assert pilot.cancel(g)
    assert pilot.authorize(raw(conv(ALLOW)),'conversation')=='pilot_no_grant'
    assert not pilot.cancel(g)
    assert pilot.issue(MASK)['may_submit']


def test_repeated_enable_same_generation(tmp_path,monkeypatch):
    import subprocess, os, sys
    root=Path(__file__).resolve().parents[2]
    state=tmp_path/'.local/state/n2sf-browser'/hashlib.sha256(os.fsencode(root)).hexdigest()[:16]
    state.mkdir(parents=True)
    (state/'ui-preflight.token').write_text('a'*64)
    cmd=[sys.executable,str(root/'browser-mode/pilot_switch.py')]
    env={**os.environ,'HOME':str(tmp_path)}
    subprocess.run(cmd+['enable','--synthetic-only','--mock-fixtures'],env=env,check=True,capture_output=True)
    marker=(state/MARKER).read_text()
    subprocess.run(cmd+['enable','--synthetic-only','--mock-fixtures','--allow-session-control'],env=env,check=True,capture_output=True)
    assert (state/MARKER).read_text()==marker
    from pilot_contract import session_control_enabled
    assert session_control_enabled(state)
    subprocess.run(cmd+['disable'],env=env,check=True,capture_output=True)
    assert not session_control_enabled(state)


def test_pilot_api_not_blocked_by_unrelated_analysis(pilot):
    import asyncio, httpx
    from fastapi import FastAPI
    from types import SimpleNamespace
    from ui_preflight import install_ui_preflight
    async def run():
        app=FastAPI();app.state.live_pilot=pilot
        async def decide(req):
            await asyncio.sleep(.03)
            return SimpleNamespace(action='HOLD',reason_code='test')
        app.state.browser_analysis=SimpleNamespace(decide=decide)
        install_ui_preflight(app,'a'*64)
        headers={'Origin':'chrome-extension://'+'a'*32,'X-N2SF-UI-Token':'a'*64}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1') as c:
            assert (await c.post('/ui-preflight',json={'prompt':'unknown'},headers=headers)).status_code==202
            r=await c.post('/ui-preflight',json={'prompt':ALLOW},headers=headers)
            assert r.status_code==200 and r.json()['may_submit']
            g=r.json()['grant_id']
            assert (await c.post('/ui-preflight',json={'cancel_grant':g},headers=headers)).json()=={'cancelled':True}
            assert pilot.grant is None
            await asyncio.sleep(.05)
    asyncio.run(run())
