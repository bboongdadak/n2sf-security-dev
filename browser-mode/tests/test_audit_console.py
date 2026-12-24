"""Local-only admin sessions, sealed originals and real integration journal linkage."""
import asyncio
import base64
import json
import secrets

import httpx
import pytest
from fastapi import FastAPI

from audit_api import PREFIX, create_console
from audit_store import AuditStore
from live_pilot import install_live_pilot
from session_guard import SessionGuard
from test_track_b_integration import HEADERS, MIXED, NEW, OP, SCHED, mock_analyzer, setup
from track_b_bridge import TrackBBridge
from ui_preflight import install_ui_preflight

HOST = 'http://127.0.0.1:28883'
ORIGIN = {'Origin': HOST}
ADMIN = 'manager'


@pytest.fixture
def registered(tmp_path):
    store = AuditStore(tmp_path)
    password = secrets.token_urlsafe(20)
    store.configure(ADMIN, password)
    credential = store.authenticate(ADMIN, password)
    store.assign('배정자 가', '장학복지팀', credential[0])
    return store, password, credential


def console(path):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=create_console(path)),
                             base_url=HOST+PREFIX+'/', headers=ORIGIN)


async def login(client, password):
    result = await client.post('session',json={'username':ADMIN,'password':password})
    assert result.status_code == 200, result.text
    assert 'HttpOnly' in result.headers['set-cookie'] and 'SameSite=strict' in result.headers['set-cookie']


def test_private_console_and_rotation(tmp_path, registered):
    store, password, auth = registered
    token = '  줄바꿈\n<svg onload=alert(1)> 차단 전 원문  '
    rid = store.begin(token, [])
    store.finish(rid, {'action':'BLOCK','reason_code':'original_grade_restricted'}, token, [])
    assert token.encode() not in store.path.read_bytes() and password.encode() not in store.path.read_bytes()
    with store.db() as db:
        raw = db.execute('SELECT original FROM submissions').fetchone()[0]
        from cryptography.fernet import InvalidToken
        with pytest.raises(InvalidToken):
            store.cipher.decrypt(raw)
    assert token.encode() not in raw
    async def run():
        async with console(tmp_path) as client:
            for path in ('requests', 'requests/'+rid, 'session', '/integration/api'):
                assert (await client.get(path)).status_code == 401
            original='requests/'+rid+'/original'
            assert (await client.post(original,json={'reason':'사고 확인'})).status_code == 401
            assert (await client.post('session',json={'username':ADMIN,'password':password},
                                      headers={'Origin':'https://example.org'})).status_code==403
            assert (await client.get('requests',headers={'Host':'example.org'})).status_code==403
            result = await client.post('session',json={'username':ADMIN,'password':password,'extra':True})
            assert result.status_code==400 and password not in result.text
            await login(client,password)
            listing=await client.get('requests',params={'q':'배정자 가','action':'BLOCK'})
            assert listing.json()['total']==1 and token not in listing.text and '차단 전 원문' not in listing.text
            assert listing.json()['items'][0]['device_id']==store.device['device_id']
            assert listing.json()['items'][0]['transmission_status']=='NOT_FORWARDED'
            assert (await client.post(original,json={'reason':' '})).status_code==400
            opened=await client.post(original,json={'reason':'모의 사고 조사'})
            assert opened.json()['prompt']==token and opened.headers['cache-control']=='no-store'
            detail=await client.get('requests/'+rid)
            assert detail.json()['views'][0]['actor']==ADMIN and '차단 전 원문' not in detail.text
            assert detail.json()['views'][0]['reason']=='모의 사고 조사'
            new=secrets.token_urlsafe(24)
            store.configure(ADMIN,new,auth)
            assert (await client.get('requests')).status_code==401
            await login(client,new)
            assert (await client.post(original,json={'reason':'재검토'})).json()['prompt']==token
            assert (await client.delete('session')).status_code==200
            assert (await client.post(original,json={'reason':'재검토'})).status_code==401
    asyncio.run(run())


def test_unregistered_rate_limit_and_interrupted(tmp_path):
    store=AuditStore(tmp_path)
    with pytest.raises(ValueError):
        store.begin('제출 문장',[])
    async def run():
        async with console(tmp_path) as c:
            payload={'username':ADMIN, 'password':secrets.token_urlsafe(18)}
            assert (await c.post('session',json=payload)).json()['error']=='setup_required'
            store.configure(ADMIN,secrets.token_urlsafe(18))
            for _ in range(5):
                assert (await c.post('session',json=payload)).status_code==401
            assert (await c.post('session',json=payload)).status_code==429
    asyncio.run(run())
    rid=store.begin('분석 중 종료',[])
    store.recover_interrupted()
    assert store.rows(rid)[0]['action']=='HOLD'


def test_audit_all_outcomes_before_release(tmp_path,registered):
    store, password, auth=registered
    setup(tmp_path)
    bridge=TrackBBridge(tmp_path,mock_analyzer(),audit=store)
    app=FastAPI()
    app.state.audit=store
    install_live_pilot(app,tmp_path,'t'*64,bridge=bridge,explicit_modes=True)
    install_ui_preflight(app,'a'*64)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://localhost',
                                      headers=HEADERS) as client, console(tmp_path) as admin:
            await login(admin,password)
            async def submit(text, **extra):
                payload={'prompt':text, 'scope':NEW, **extra}
                result=await client.post('/ui-preflight',json=payload)
                assert result.status_code in (200,202), result.text
                item=result.json()
                if item['state']=='pending':
                    for _ in range(100):
                        result=await client.post('/ui-preflight',json={'job_id':item['job_id']})
                        if result.json()['state']=='done':
                            item=result.json()
                            break
                        await asyncio.sleep(.01)
                assert item['state']=='done'
                rid=item['request_id']
                saved=(await admin.post('requests/'+rid+'/original',json={'reason':'동작 검증'})).json()
                assert saved['prompt']==text and saved['request_id']==rid
                return item, saved['files']
            hold,_=await submit('등록되지 않은 대화',scope={})
            assert hold['action']=='HOLD' and hold['reason_code']=='pilot_chat_scope_unverified'
            early,_=await submit('대화 식별 실패',scope_error='scope_missing')
            assert early['action']=='HOLD'
            masked,_=await submit(MIXED)
            assert masked['action']=='MASK' and masked['approved_prompt']==OP
            app.state.live_pilot.cancel(masked['grant_id'])
            allowed,_=await submit(OP)
            assert allowed['action']=='ALLOW'
            pilot=app.state.live_pilot
            bridge.release(pilot.grant['review'])
            pilot.grant=None
            log={'timestamp':'2026-12-19T12:34:56Z','action':'ALLOW','destination':'chatgpt.com',
                 'request_id':allowed['request_id'],'status':403,'outcome':'UPSTREAM_RESPONDED'}
            (tmp_path/'proxy-events.jsonl').write_text(json.dumps(log))
            blocked,_=await submit(SCHED)
            assert blocked['action']=='BLOCK'
            assert [x.analysis.input.text for x in bridge.journal.history(bridge.policy_hash)]==[OP]
            assert OP.encode() not in (tmp_path/'integration.sqlite3').read_bytes()
            guard=SessionGuard(tmp_path,lambda:None)
            guard.alert('extension_signal_lost')
            response=(await admin.get('requests')).json()
            events=(await admin.get('protection')).json()
            assert events['active']['reason_code']=='extension_signal_lost'
            guard.heartbeat('ready')
            assert guard.set_paused(True)
            assert (await admin.get('protection')).json()['pauses'][0]['end_reason'] is None
            assert guard.set_paused(False)
            assert (await admin.get('protection')).json()['pauses'][0]['end_reason']=='manual'
            guard.close()
            assert response['total']==5 and response['counts']==dict(ALLOW=1,MASK=1,BLOCK=1,HOLD=2,PENDING=0)
            assert (await admin.get('requests?view=events')).json()['total']==4
            assert (await admin.get('requests?view=grades')).json()['total']==3
            assert (await admin.get('requests?view=graph')).json()['total']>=2
            assert (await admin.get('requests/'+allowed['request_id'])).json()['http_status']==403
            detail=(await admin.get('requests/'+blocked['request_id'])).json()
            assert allowed['request_id'] in detail['related']
            assert detail['assignee']=='배정자 가'
            assert MIXED.encode() not in store.path.read_bytes()
            seen=[]
            async def observe(inp):
                seen.append(inp.text)
                raise ValueError('synthetic_failure')
            bridge.analyze=observe
            raw='장학금 신청 자료'
            doc={'path':'장학금/안내문.txt','data':base64.b64encode(raw.encode()).decode()}
            res,files=await submit('요약',attachments=[doc])
            assert seen==['요약\n\n[첨부 장학금/안내문.txt]\n'+raw]
            assert files[0]['text']==raw and files[0]['path']==doc['path'] and not res['may_submit']
            res,files=await submit('요약',attachments=[dict(doc,path='손상.hwp')])
            assert res['reason_code']=='attachment_format_mismatch' and files[0]['status']=='failed'
            assert len(seen)==1 and (await admin.get('requests?files=true')).json()['total']==2
            old=store.device
            store.assign('배정자 나','장학복지팀',auth[0])
            assert store.device['device_id']==old['device_id'] and store.device['principal_id']!=old['principal_id']
            assert TrackBBridge(tmp_path,mock_analyzer(),audit=store).journal.history(bridge.policy_hash)==[]
            assert (await admin.get('requests/'+blocked['request_id'])).json()['assignee']=='배정자 가'
    asyncio.run(run())
