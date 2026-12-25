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
from integration_dashboard import attach_network, detail, read_dashboard
from live_pilot import install_live_pilot
from response_store import MAX_RESPONSE_BYTES, save_response
from schemas.decisions import DecisionResponse
from session_guard import SessionGuard
from test_track_b_integration import FOLLOW, HEADERS, MIXED, NEW, OP, SCHED, envelope, mock_analyzer, setup
from track_b_bridge import Journal, Review, TrackBBridge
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


def test_aegis_logo_available_before_login(tmp_path):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_console(tmp_path)),
                                     base_url=HOST) as client:
            page = (await client.get('/')).text
            assert '<title>Aegis</title>' in page
            assert page.count('src="/assets/aegis.png"') == 2
            assert 'href="/assets/aegis.png"' in page
            logo = await client.get('/assets/aegis.png')
            assert logo.status_code == 200 and logo.headers['content-type'] == 'image/png'
            assert logo.content.startswith(b'\x89PNG\r\n\x1a\n')
            assert (await client.get('/assets/other.png')).status_code == 401
    asyncio.run(run())


def test_local_pretendard_font_available_before_login(tmp_path):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_console(tmp_path)),
                                     base_url=HOST) as client:
            style = await client.get('/console.css')
            assert '/PretendardVariable.woff2' in style.text
            asset = await client.get('/PretendardVariable.woff2', headers=ORIGIN)
            assert asset.status_code == 200 and asset.headers['content-type'] == 'font/woff2'
            assert asset.content.startswith(b'wOF2')
            assert "default-src 'self'" in asset.headers['content-security-policy']
            license_text = await client.get('/Pretendard-LICENSE.txt')
            assert 'Kil Hyung-jin' in license_text.text and 'SIL OPEN FONT LICENSE Version 1.1' in license_text.text
            assert (await client.get('/PretendardVariable.woff2', headers={'Origin':'https://example.org'})).status_code == 403
            assert (await client.get('/other.woff2')).status_code == 401
    asyncio.run(run())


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


def test_response_access_is_private_and_audited_separately(tmp_path, registered):
    store, password, auth = registered
    prompt = '가상 입력 원문'
    answer = '  가상 답변 본문\n<svg onload=alert(1)>  '
    rid = store.begin(prompt, [])
    store.finish(rid, dict(action='ALLOW', reason_code='admin_approved'), prompt, [])
    path = 'requests/' + rid
    read = path + '/response'
    reason = {'reason':'  가상 응답 확인  '}

    async def run():
        async with console(tmp_path) as client:
            assert (await client.post(read, json=reason)).status_code == 401
            await login(client, password)
            assert not (await client.get(path)).json()['response_available']
            assert (await client.post(read, json=reason)).status_code == 404
            assert save_response(tmp_path, rid, answer)
            assert not save_response(tmp_path, rid, '두 번째 답변')
            assert '가상 답변 본문'.encode() not in store.path.read_bytes()
            assert (await client.get(read)).status_code == 405
            assert (await client.post(read, json=reason, headers={'Origin':'https://example.org'})).status_code == 403
            for invalid in ({}, {'reason':'  '}, {'reason':'가'}, {'reason':'가'*201}, {**reason, 'extra':True}):
                assert (await client.post(read, json=invalid)).status_code == 400
            listing = await client.get('requests')
            assert 'response_available' not in listing.json()['items'][0]
            assert '가상 답변 본문' not in listing.text
            info = await client.get(path)
            assert info.json()['response_available'] and not info.json()['response_views']
            assert '가상 답변 본문' not in info.text
            reply = await client.post(read, json=reason)
            assert reply.json() == {'request_id':rid, 'text':answer}
            assert reply.headers['cache-control'] == 'no-store'
            info = (await client.get(path)).json()
            assert not info['views'] and len(info['response_views']) == 1
            view = info['response_views'][0]
            assert view['actor'] == ADMIN and view['reason'] == '가상 응답 확인' and view['at']
            assert (await client.post(path+'/original', json={'reason':'질문 확인'})).json()['prompt'] == prompt
            info = (await client.get(path)).json()
            assert info['views'][0]['reason']=='질문 확인' and info['response_views']==[view]
            new = secrets.token_urlsafe(24)
            store.configure(ADMIN, new, auth)
            assert (await client.post(read, json=reason)).status_code == 401
            await login(client, new)
            assert (await client.post(read, json=reason)).json()['text']==answer
    asyncio.run(run())


def test_response_storage_requires_verified_request_and_matching_envelope(tmp_path, registered):
    store, password, auth = registered
    absent = tmp_path / 'no-audit'
    absent.mkdir(mode=0o700)
    rid = store.begin('가상 문장', [])
    assert not save_response(absent, rid, '응답') and not (absent/'audit.sqlite3').exists()
    assert not save_response(tmp_path, rid, '미판정')
    for action in ('HOLD', 'BLOCK'):
        other = store.begin('다른 문장', [])
        store.finish(other, dict(action=action, reason_code='held'), '다른 문장', [], wait=action=='HOLD')
        assert not save_response(tmp_path, other, '응답')
    store.finish(rid, dict(action='MASK', reason_code='replacement_approved'), '가상 문장', [])
    for invalid in ('\n ', '가'*(MAX_RESPONSE_BYTES//3+1), '\ud800', None):
        assert not save_response(tmp_path, rid, invalid)
    assert save_response(tmp_path, rid, '첫 번째 요청의 답변')
    assert store.reveal(rid, ADMIN, '가상 확인', auth, response=True)['text']=='첫 번째 요청의 답변'
    second = store.begin('둘째 문장', [])
    store.finish(second, dict(action='ALLOW', reason_code='open'), '둘째 문장', [])
    assert save_response(tmp_path, second, '두 번째 요청의 답변')
    with store.db() as db:
        first = db.execute('SELECT body FROM responses WHERE request_id=?', (rid,)).fetchone()[0]
        original = db.execute('SELECT original FROM submissions WHERE request_id=?', (second,)).fetchone()[0]

    async def run():
        async with console(tmp_path) as client:
            await login(client, password)
            path = 'requests/' + second
            for invalid in (first, original, first[:-9], b'bad'):
                with store.db() as db:
                    db.execute('UPDATE responses SET body=? WHERE request_id=?', (invalid, second))
                result = await client.post(path+'/response', json={'reason':'검증 목적'})
                assert result.status_code==503 and result.json()=={'error':'evidence_unavailable'}
            assert not (await client.get(path)).json()['response_views']
    asyncio.run(run())


def test_overview_activity_uses_all_filtered_rows_and_seoul_hours(tmp_path, registered, monkeypatch):
    store, password, _ = registered
    monkeypatch.setattr('audit_api.utc', lambda: '2026-12-24T15:30:00+00:00')
    for received, action, reason in [
        ('2026-12-23T14:59:59Z', 'BLOCK', 'earlier'),
        ('2026-12-23T15:00:00Z', 'BLOCK', 'restricted'),
        ('2026-12-23T16:00:00Z', 'HOLD', 'review'),
        ('2026-12-24T14:59:59Z', 'BLOCK', 'restricted'),
        ('2026-12-24T14:59:59Z', 'ALLOW', 'open'),
        ('2026-12-24T15:00:00Z', 'BLOCK', 'other'),
    ]:
        monkeypatch.setattr('audit_store.utc', lambda at=received: at)
        rid = store.begin('비공개', [])
        store.finish(rid, dict(action=action, reason_code=reason), '비공개', [])

    async def run():
        async with console(tmp_path) as client:
            await login(client, password)
            page = (await client.get('requests?limit=1&offset=1')).json()
            assert len(page['items']) == 1 and page['total'] == 6
            blocked = {'total': 1, 'blocked': 1, 'held': 0}
            empty = {'total': 0, 'blocked': 0, 'held': 0}
            assert page['activity'] == {
                'start': '2026-12-24T01:00:00+09:00',
                'hours': [{'total': 1, 'blocked': 0, 'held': 1}] + [empty] * 21 + [{'total': 2, 'blocked': 1, 'held': 0}, blocked],
            }
            day = (await client.get('requests?day=2026-12-24&action=BLOCK')).json()
            assert day['activity'] == {
                'start': '2026-12-24T00:00:00+09:00', 'hours': [blocked] + [empty] * 22 + [blocked],
            }
            search = (await client.get('requests?q=restricted')).json()
            assert search['activity']['hours'] == [empty] * 22 + [blocked, empty]
            assert 'activity' not in (await client.get('requests?view=requests')).json()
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


def test_only_final_conversation_stage_is_history_evidence(tmp_path):
    item = dict(request_id='example', action='MASK', network=[])
    event = dict(request_id='example', action='MASK', destination='chatgpt.com', stage='conversation',
                 outcome='UPSTREAM_RESPONDED', status=200, prompt='sensitive')
    rows = [dict(event, stage='prepare'), dict(event, stage='session'), dict(event, action='ALLOW'),
            dict(event, destination='unknown'), dict(event, request_id='other'), dict(event, status=403)]
    (tmp_path/'proxy-events.jsonl').write_text('\n'.join(json.dumps(x) for x in rows))
    attach_network(tmp_path, [item], conversation_only=True)
    assert item['network'] == [{'outcome':'UPSTREAM_RESPONDED', 'status':403}]
    paid = dict(item, network=[], analysis={'combination':{}})
    assert attach_network(tmp_path, [paid])[0]['network'] == item['network']


def test_unresolved_first_question_is_not_a_combination_failure(tmp_path, registered):
    store, password, _ = registered
    journal = Journal(tmp_path/'integration.sqlite3')
    decision = dict(action='HOLD', reason_code='classification_unresolved')
    ids = []
    for history, calls, graph in [(0, 0, None), (1, 0, None), (1, 2, {'status': 'hold'})]:
        rid = store.begin('미분류 질문', [])
        store.finish(rid, decision, '미분류 질문', [])
        evidence = dict(original_grade=None, graph=graph, combination=dict(
            history_count=history, calls=calls, checked=bool(graph), review_needed=True))
        journal.record(Review(DecisionResponse(**decision), rid, 'check', evidence))
        ids.append(rid)

    async def run():
        async with console(tmp_path) as client:
            await login(client, password)
            for view in ('overview', 'events'):
                rows = (await client.get('requests', params={'view':view})).json()['items']
                first = next(row for row in rows if row['request_id'] == ids[0])
                assert first['action'] == 'HOLD' and first['reason_code'] == 'classification_unresolved'
                assert not first.get('review_incomplete')
            graph = (await client.get('requests?view=graph')).json()['items']
            assert {row['request_id'] for row in graph} == set(ids[1:])
            for rid in ids:
                data = (await client.get('requests/'+rid)).json()
                assert data['combination']['review_needed'] == (rid != ids[0])
    asyncio.run(run())


def test_paid_general_is_distinct_from_unknown_and_public(tmp_path, registered):
    store, password, _ = registered
    journal = Journal(tmp_path/'integration.sqlite3')
    private = '가상 질문 원문'
    ids = {}
    for grade, category, action, reason in [
        (None, 'meal_recommendation', 'ALLOW', 'general_query_allowed'),
        (None, private, 'HOLD', 'public_proof_required'),
        ('O', None, 'ALLOW', 'open_grade_allowed'),
    ]:
        rid = store.begin(private, [])
        ids[reason] = rid
        store.finish(rid, dict(action=action, reason_code=reason), private, [])
        original = dict(status='success' if action == 'ALLOW' else 'partial', general_category=category,
                        rules=['SCH-23', private] if grade else [], analyzer_version='test-review',
                        diagnostics={'rejections':[{'reason':private}]}, quote=private)
        evidence = dict(original=original, original_grade=grade, difc={'effective_grade':grade},
                        model='gpt-6.3-astra', combination=dict(history_count=0, calls=2, checked=False,
                        review_needed=action == 'HOLD', assets=[]))
        journal.record(Review(DecisionResponse(action=action, reason_code=reason), rid, 'check', evidence))

    async def run():
        async with console(tmp_path) as client:
            await login(client, password)
            assert (await client.get('requests?view=graph')).json()['total'] == 0
            for kind, reason in [('GENERAL','general_query_allowed'), ('UNKNOWN','public_proof_required'),
                                 ('O','open_grade_allowed')]:
                listing = await client.get('requests', params={'grade':kind})
                assert listing.json()['total'] == 1 and private not in listing.text
                row = listing.json()['items'][0]
                assert row['request_id'] == ids[reason]
                result = await client.get('requests/'+row['request_id'])
                assert result.status_code == 200 and private not in result.text
                data = result.json()
                assert data['engine'] == 'test-review' and data['combination']['calls'] == 2
                if kind == 'GENERAL':
                    assert row['general_category'] == 'meal_recommendation' and '메뉴' in data['general_name']
                    assert data['original_grade'] is None and data['effective_grade'] is None
                else:
                    assert 'general_category' not in row
                if kind == 'O':
                    assert data['rule_ids'] == ['SCH-23'] and data['asset_names']['SCH-23'] == '장학금 신청 공지사항'
    asyncio.run(run())


def test_paid_hold_details_are_scoped_and_code_only(tmp_path, registered):
    store, password, _ = registered
    journal = Journal(tmp_path/'integration.sqlite3')
    private = '가상 원문과 파일명.png'
    ids = []
    for part in ('original', 'replacement'):
        rid = store.begin(private, [])
        ids.append(rid)
        decision = dict(action='HOLD', reason_code='analysis_unresolved')
        store.finish(rid, decision, private, [])
        evidence = dict(combination=dict(history_count=0, calls=1), original=dict(status='success'))
        evidence[part] = dict(status='partial', hold_reason='NO_VERIFIED_MATCH',
                              general_review='GENERAL_RESTRICTED_FILENAME' if part=='original' else 'GENERAL_REPLACEMENT_DISABLED',
                              issues=['MISSING_EVIDENCE', private, 'MISSING_EVIDENCE', {'quote':private}, 'UNKNOWN_PRIVATE_CODE'],
                              diagnostics={'quote':private})
        journal.record(Review(DecisionResponse(**decision), rid, 'check', evidence))

    async def run():
        async with console(tmp_path) as client:
            await login(client, password)
            listing = await client.get('requests')
            assert private not in listing.text and 'diagnostics' not in listing.text
            for rid, part in zip(ids, ('original', 'replacement')):
                result = await client.get('requests/'+rid)
                assert result.status_code == 200 and private not in result.text
                data = result.json()
                assert data['reason_code']=='analysis_unresolved'
                codes = data['diagnostics']
                general = 'GENERAL_RESTRICTED_FILENAME' if part=='original' else 'GENERAL_REPLACEMENT_DISABLED'
                assert [(c['part'],c['stage'],c['reason']) for c in codes] == [
                    (part,'hold_reason','NO_VERIFIED_MATCH'), (part,'general_review',general),
                    (part,'issues','MISSING_EVIDENCE')]
                assert ('파일명' if part=='original' else '마스킹') in codes[1]['message']
                item = read_dashboard(tmp_path, request_id=rid)[0]
                audit = detail(tmp_path, item)['browser_audit'][part]
                assert audit == dict(status='partial', hold_reason='NO_VERIFIED_MATCH',
                                     general_review=general, issues=['MISSING_EVIDENCE'])
    asyncio.run(run())


def test_paid_review_and_delivery_are_separate(tmp_path, registered):
    store, password, _ = registered
    journal = Journal(tmp_path/'integration.sqlite3')
    private = '가상 학생의 소득 원문'
    first = store.begin('앞선 질문', [])
    store.finish(first, dict(action='ALLOW',reason_code='open_grade_allowed'), '앞선 질문', [])
    for action, reason, calls in [('BLOCK','combination_grade_restricted',2), ('HOLD','paid_auth_unavailable',0)]:
        rid = store.begin(private, [])
        store.finish(rid, dict(action=action,reason_code=reason), private, [])
        evidence = dict(engine='University v0.4', model='gpt-6.3-astra' if calls else None,
            original_grade='O', difc={'effective_grade':'S' if calls else None},
            graph={'status':'block', 'rule_predicates':['SCH-04', private]} if calls else None,
            related_requests=[{'request_id':first}] if calls else [],
            combination=dict(history_count=1, calls=calls, checked=bool(calls), review_needed=not calls,
                             assets=['SCH-04', 'LIFE-03', private, 'SCH-04 '+private, 'SCH-31',
                                     'ABC-01', 'HR-０１', None] if calls else {'IT-01': private},
                             asset_names={'SCH-04': private}, raw_answer=private))
        journal.record(Review(DecisionResponse(action=action, reason_code=reason), rid, 'check', evidence))
    async def run():
        async with console(tmp_path) as client:
            await login(client,password)
            listing = await client.get('requests?view=graph')
            assert listing.json()['total'] == 2 and private not in listing.text
            for row in listing.json()['items']:
                assert 'combination' not in row and row['transmission_status']=='NOT_FORWARDED'
                result = await client.get('requests/'+row['request_id'])
                assert result.status_code == 200 and private not in result.text
                data = result.json()
                assert data['engine']=='University v0.4'
                if row['action']=='BLOCK':
                    assert data['combination']==dict(history_count=1, calls=2, checked=True,
                                                      review_needed=False, assets=['SCH-04', 'LIFE-03'])
                    assert data['asset_names']=={'SCH-04':'소득 및 재산 정보','LIFE-03':'공개 시설/행사 이용 안내'}
                    assert data['related']==[first] and data['effective_grade']=='S'
                else:
                    assert data['reason_code']=='paid_auth_unavailable'
                    assert data['graph_status'] is None and data['review_incomplete']
                    assert data['combination']['calls']==0 and data['model'] is None
                    assert data['combination']['assets']==[]
                    assert data['combination']['review_needed'] and not data['related']
    asyncio.run(run())
    saved = detail(tmp_path,read_dashboard(tmp_path)[0])
    assert saved['source']=='browser_combination' and saved['qwen_analysis'] is None


def test_audit_all_outcomes_before_release(tmp_path,registered,monkeypatch):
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
            assert pilot.authorize(envelope(OP),'conversation')=='pilot_allow_authorized'
            assert pilot.bind_scope(FOLLOW, allowed['grant_id'])
            log={'timestamp':'2026-12-19T12:34:56Z','action':'ALLOW','destination':'chatgpt.com',
                 'request_id':allowed['request_id'],'stage':'conversation','status':200,'outcome':'UPSTREAM_RESPONDED'}
            (tmp_path/'proxy-events.jsonl').write_text(json.dumps(log))
            blocked,_=await submit(SCHED,scope=FOLLOW)
            assert blocked['action']=='BLOCK'
            history,count=bridge.journal.confirmed_history(bridge.policy_hash,allowed['request_id'],blocked['request_id'])
            assert count==1 and [x.analysis.input.text for x in history]==[OP]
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
            assert (await admin.get('requests/'+allowed['request_id'])).json()['http_status']==200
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
            monkeypatch.setattr('attachments._image',lambda *_:'장학금 신청 기간')
            res,files=await submit('요약',attachments=[dict(doc,path='안내.png')])
            assert seen[-1]=='요약\n\n[첨부 안내.png]\n장학금 신청 기간'
            assert files[0]['kind']=='image' and files[0]['text']=='장학금 신청 기간'
            assert 'data' not in files[0]
            old=store.device
            store.assign('배정자 나','장학복지팀',auth[0])
            assert store.device['device_id']==old['device_id'] and store.device['principal_id']!=old['principal_id']
            assert TrackBBridge(tmp_path,mock_analyzer(),audit=store).journal.history(bridge.policy_hash)==[]
            assert (await admin.get('requests/'+blocked['request_id'])).json()['assignee']=='배정자 가'
    asyncio.run(run())
