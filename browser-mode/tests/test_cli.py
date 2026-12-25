"""CLI and migration behavior without touching a real Windows CA or Ollama."""
import argparse
import asyncio
from contextlib import ExitStack, closing
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import httpx
import pytest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('n2sf_cli',ROOT/'n2sf.py')
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)


def test_admin_log_shows_only_verified_operations(tmp_path, monkeypatch, capsys):
    from session_guard import SessionGuard
    monkeypatch.setattr(cli, 'STATE', tmp_path)
    assert cli.main(['browser-log','--admin']) == 0
    assert '전환 요청이 없습니다' in capsys.readouterr().out
    guard = SessionGuard(tmp_path, lambda:None)
    try:
        for _ in range(31):
            guard.record_change('disable', 'wrong_password')
        guard.record_change('disable', 'ok')
        guard.record_change('enable', 'ok')
        assert guard.db.execute('SELECT COUNT(*) FROM admin_changes').fetchone()[0] == 30
    finally:
        guard.close()
    assert cli.main(['browser-log','--admin']) == 0
    output = capsys.readouterr().out
    assert '3분 중지 | 확장 전용 비밀번호 불일치' in output
    assert '3분 중지 | 성공' in output and '다시 시작 | 성공' in output


@pytest.fixture
def dashboard_state(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(cli, 'active_local', lambda: [])
    state = tmp_path / '.local/state/n2sf-browser' / cli.STATE.name
    monkeypatch.setattr(cli, 'STATE', state)
    return state


def test_reset_logs_preserves_settings_and_backs_up_all_stores(dashboard_state, capsys):
    from audit_store import AuditStore
    from paid_history import PaidJournal
    from session_guard import SessionGuard

    state = dashboard_state
    assert cli.main(['reset-logs']) == 0 and not state.exists()
    audit = AuditStore(state)
    key = (state/'history.key').read_bytes()
    with audit.db() as db:
        db.execute("INSERT INTO administrator VALUES(1,'admin','hash','rev',X'01',X'02')")
        db.execute("INSERT INTO submissions VALUES('r','now',NULL,'pc','p','a','d','HOLD','review',0,X'03')")
        db.execute("INSERT INTO responses VALUES('r','now',X'04')")
        db.execute("INSERT INTO hold_reviews(request_id,initial_reason,expires_at,status) VALUES('r','review','later','pending')")
        audit.event(db, 'admin', 'read', 'r')
    journal = PaidJournal(state, audit)
    with closing(journal.connect()) as db, db:
        db.execute("INSERT INTO decisions VALUES('r','now','ALLOW','ok','{}','released')")
        db.execute("INSERT INTO paid_releases VALUES('r','p','r',X'05')")
        db.execute("INSERT INTO possible_exposures VALUES('r','now','policy','source','{}','p')")
    with closing(SessionGuard(state, lambda: None)) as guard, guard.db:
        guard.record_change('disable', 'ok')
        guard.db.execute("INSERT INTO incidents VALUES(1,'s','lost','now','later',1)")
        guard.db.execute("INSERT INTO pauses VALUES(1,'now','later','manual')")

    assert cli.main(['reset-logs']) == 0
    backup, = state.glob('backup_*')
    assert str(backup) in capsys.readouterr().out
    assert backup.stat().st_mode & 0o077 == 0
    assert (state/'history.key').read_bytes() == key
    keep = {'administrator', 'device', 'admin_events', 'admin_changes'}
    for path in state.glob('*.sqlite3'):
        with closing(sqlite3.connect(path)) as current, closing(sqlite3.connect(backup/path.name)) as saved:
            for table, in current.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                original = saved.execute(f'SELECT * FROM {table}').fetchall()
                assert original
                assert current.execute(f'SELECT * FROM {table}').fetchall() == (original if table in keep else [])
    assert cli.main(['reset-logs']) == 0
    assert list(state.glob('backup_*')) == [backup]


def test_reset_logs_rolls_back_all_stores_on_error(dashboard_state):
    state = dashboard_state
    state.mkdir(mode=0o700, parents=True)
    for name, table in [('audit', 'submissions'), ('protection', 'incidents')]:
        with closing(sqlite3.connect(state/(name+'.sqlite3'))) as db, db:
            db.execute(f'CREATE TABLE {table}(id INTEGER)')
            db.execute(f'INSERT INTO {table} VALUES(1)')
            if name == 'protection':
                db.execute("CREATE TRIGGER fail BEFORE DELETE ON incidents BEGIN SELECT RAISE(ABORT,'fail'); END")
    assert cli.main(['reset-logs']) == 1
    with closing(sqlite3.connect(state/'audit.sqlite3')) as db:
        assert db.execute('SELECT id FROM submissions').fetchall() == [(1,)]


def test_reset_logs_refuses_active_session(monkeypatch, dashboard_state):
    import control
    monkeypatch.setattr(control, 'STATE', dashboard_state)
    monkeypatch.setattr(control, 'active', lambda: 123)
    with pytest.raises(RuntimeError, match='n2sf.py stop'):
        control.reset_logs()
    monkeypatch.setattr(cli, 'active_local', lambda: [True])
    assert cli.main(['reset-logs']) == 1


def test_reset_logs_requires_backup_before_clearing_partial_install(monkeypatch, dashboard_state):
    import control
    state = dashboard_state
    state.mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(control, 'STATE', state)
    monkeypatch.setattr(control, 'active', lambda: None)
    path = state/'integration.sqlite3'
    with closing(sqlite3.connect(path)) as db, db:
        db.execute('CREATE TABLE decisions(id INTEGER)')
        db.execute('INSERT INTO decisions VALUES(1)')
    with monkeypatch.context() as patch:
        patch.setattr(control.tempfile, 'mkdtemp', lambda **kwargs: state/'missing'/'backup')
        with pytest.raises(sqlite3.OperationalError):
            control.reset_logs()
    with closing(sqlite3.connect(path)) as db:
        assert db.execute('SELECT id FROM decisions').fetchall() == [(1,)]
    assert cli.main(['reset-logs']) == 0
    assert list(state.glob('*.sqlite3')) == [path]
    with closing(sqlite3.connect(path)) as db:
        assert db.execute('SELECT id FROM decisions').fetchall() == []


def test_help(capsys):
    with pytest.raises(SystemExit) as e: cli.main(['--help'])
    assert e.value.code==0
    assert 'browser' in capsys.readouterr().out


def test_status_reports_failed_windows_certificate_check(monkeypatch,capsys):
    monkeypatch.setenv('WSL_DISTRO_NAME','Ubuntu-24.04')
    monkeypatch.setattr(cli.shutil,'which',lambda name:'powershell.exe')
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False,'ready':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    def fail_status(command,*,check=True,**kwargs):
        assert command[-1]=='session-status'
        if check:
            raise cli.subprocess.CalledProcessError(1,command)
    monkeypatch.setattr(cli,'command',fail_status)
    assert cli.main(['status'])==1
    assert 'session-status' in capsys.readouterr().err


def test_browser_log_is_local_and_redacted(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    assert cli.main(['browser-log'])==0
    assert '기록이 없습니다' in capsys.readouterr().out
    base={'timestamp':'2026-12-13T01:02:03+00:00','request_id':'private-id','prompt':'private-text'}
    local=dict(base,stage='conversation',outcome='NOT_FORWARDED',local_status=403,
               reason_code='pilot_request_unverified',detail_code='pilot_context_mismatch')
    remote=dict(base,stage='conversation',outcome='UPSTREAM_RESPONDED',status=403,
                reason_code='pilot_allow_authorized',detail_code='private-text')
    old=dict(base,outcome='NOT_FORWARDED',reason_code='unsupported_route')
    log=tmp_path/'proxy-events.jsonl'
    log.write_text('\n'.join(map(json.dumps,[local,remote,old]))+'\nnot-json\n')
    assert cli.main(['browser-log'])==0
    output=capsys.readouterr().out
    assert '12-13 10:02:03 | 질문 제출 | 전송 안 됨 | 403 | pilot_request_unverified / pilot_context_mismatch' in output
    assert '외부 응답 완료 | 403' in output and '미분류 | 전송 안 됨 | - | unsupported_route' in output
    assert '건너뛰었습니다' in output and 'private' not in output


def test_browser_log_skips_old_and_incomplete_rows(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    row={'timestamp':'2026-12-13T01:02:03+00:00','stage':'prepare','outcome':'NOT_FORWARDED',
         'reason_code':'unsupported_route','local_status':403}
    (tmp_path/'proxy-events.jsonl').write_bytes(b'old\n'+(json.dumps(row)+'\n').encode()*24+b'{"bad":"\xff')
    assert cli.main(['browser-log'])==0
    output=capsys.readouterr().out
    assert output.count('전송 준비')==24 and output.count('건너뛰었습니다')==1


def test_route_log_shows_latest_run_without_raw_urls(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    base={'timestamp':'2026-12-13T01:02:03+00:00','method':'GET','category':'account',
          'has_query':True,'path_shape':'/private-name?secret','query_fields':['private-field']}
    rows=[dict(base,outcome='UPSTREAM_RESPONDED',status=500),
          dict(timestamp=base['timestamp'],outcome='STARTED'),
          dict(base,outcome='NOT_FORWARDED',status=403,reason_code='unsupported_route',
               path_only_policy='read',policy='deny'),
          dict(base,outcome='UPSTREAM_RESPONDED',status=200)]
    (tmp_path/'route-diagnostics.jsonl').write_text('\n'.join(map(json.dumps,rows)))
    assert cli.main(['browser-log','--routes'])==0
    result=capsys.readouterr().out
    assert '경로 진단 시작' in result and 'GET 계정 확인 (조회 조건 거절)' in result
    assert '전송 안 됨 | 403' in result and '외부 응답 완료 | 200' in result
    assert all(value not in result for value in ('500','private','secret'))


def test_login_log_keeps_auth_results_after_page_assets(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    base={'timestamp':'2026-12-13T01:02:03+00:00','method':'GET','path_shape':'/private?code=secret',
          'outcome':'UPSTREAM_RESPONDED','status':200}
    rows=[dict(base,category='login_status',status=500),dict(base,outcome='STARTED'),
          dict(base,method='POST',category='cookie_consent',status=204),
          dict(base,category='login_social',status=302),
          dict(base,method='POST',category='login_start',outcome='NOT_FORWARDED',status=403,
               reason_code='auth_form_rejected'),
          dict(base,category='login_callback',status=403)]+[dict(base,category='assets')]*80
    log=tmp_path/'route-diagnostics.jsonl'
    log.write_text('\n'.join(map(json.dumps,rows))+'\n{')
    assert cli.main(['browser-log','--login'])==0
    result=capsys.readouterr().out
    assert 'POST 쿠키 설정 | 외부 응답 완료 | 204' in result
    assert 'GET 외부 계정 로그인 시작 | 외부 응답 완료 | 302' in result
    assert 'POST 로그인 시작 | 전송 안 됨 | 403 | auth_form_rejected' in result
    assert 'GET 로그인 복귀 | 외부 응답 완료 | 403' in result
    assert all(x not in result for x in ('500','private','secret','화면 파일'))
    with log.open('a') as f:
        f.write('\n'+json.dumps({'outcome':'STARTED'}))
    assert cli.main(['browser-log','--login'])==0
    assert '로그인 기록이 없습니다' in capsys.readouterr().out


def test_route_log_separates_history_status_and_hides_unknown_values(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    base={'timestamp':'2026-12-13T01:02:03+00:00','method':'GET','category':'history',
          'outcome':'UPSTREAM_RESPONDED','status':200}
    rows=[dict(base,path_shape='/c/<segment>'),
          dict(base,path_shape='/backend-api/conversations',has_query=True,query_issue='unverified_option',
               path_only_policy='read',policy='deny',outcome='NOT_FORWARDED',status=403),
          dict(base,path_shape='/backend-api/conversation/<segment>'),
          dict(base,category='message_list',path_shape='/private-value',has_query=True),
          dict(base,path_shape='/private-value',has_query=True,query_issue='private_value')]
    (tmp_path/'route-diagnostics.jsonl').write_text('\n'.join(map(json.dumps,rows)))
    assert cli.main(['browser-log','--routes'])==0
    result=capsys.readouterr().out
    assert 'GET 대화 페이지 | 외부 응답 완료 | 200' in result
    assert 'GET 대화 목록 (조회 조건 거절) 용도를 확인하지 못한 옵션 | 전송 안 됨 | 403' in result
    assert 'GET 개별 대화 조회 | 외부 응답 완료 | 200' in result
    assert 'GET 메시지 목록 조회 (조건 있음) | 외부 응답 완료 | 200' in result
    assert 'private' not in result and '/backend-api' not in result


def test_route_log_names_screen_features_but_never_untrusted_labels(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    rows=[dict(timestamp='2026-12-13T01:00:00+00:00',method='GET',category='other_api',feature=name,
               read_issue='fetch_context' if name=='dots' else 'sensitive',tilde_reference=name=='sensitive',
               outcome='NOT_FORWARDED',status=403,path_shape='/sensitive',reason_code='unsupported_route')
          for name in ('dots','projects','plugins','sensitive')]
    (tmp_path/'route-diagnostics.jsonl').write_text('\n'.join(map(json.dumps,rows)))
    assert cli.main(['browser-log','--routes'])==0
    output=capsys.readouterr().out
    assert all('GET '+label in output for label in ('Dot','프로젝트 관련','플러그인 관련','기타 API'))
    assert 'GET Dot 요청 용도 미확인' in output
    assert 'GET 기타 API (~ 참조)' in output
    assert 'sensitive' not in output


def test_browser_log_separates_screen_from_uploads(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'STATE',tmp_path)
    base={'timestamp':'2026-12-13T01:02:03+00:00','outcome':'NOT_FORWARDED','method':'POST'}
    uploads=[dict(base,category=k,stage=k,reason_code=k+'_upload_blocked') for k in ('file','audio')]
    screen=dict(base,category='screen',method='GET',outcome='UPSTREAM_RESPONDED',status=200)
    (tmp_path/'route-diagnostics.jsonl').write_text('\n'.join(map(json.dumps,[screen,*uploads])))
    (tmp_path/'proxy-events.jsonl').write_text('\n'.join(map(json.dumps,uploads)))
    assert cli.main(['browser-log','--routes'])==0
    output=capsys.readouterr().out
    assert 'GET 화면 조회' in output and 'POST 파일 전송' in output and 'POST 음성 전송' in output
    assert cli.main(['browser-log'])==0
    output=capsys.readouterr().out
    assert '파일 전송' in output and '음성 전송' in output and '화면 조회' not in output


def test_configure_reuse(tmp_path,monkeypatch):
    monkeypatch.setattr(cli,'CONFIG',tmp_path/'runtime.json')
    monkeypatch.setattr(cli,'ROOT',tmp_path)
    for key in ('N2SF_BROWSER_PYTHON','N2SF_DEMO_PYTHON','N2SF_BROWSER_MITMDUMP','N2SF_VERIFY_MITMDUMP'):
        monkeypatch.delenv(key,raising=False)
    a=tmp_path/'python'; b=tmp_path/'mitmdump'
    for p in (a,b): p.write_text('#!/bin/sh\n'); p.chmod(0o700)
    cli.configure(argparse.Namespace(python=str(a),mitmdump=str(b)))
    assert cli.runtime()==(str(a),str(b))
    assert cli.CONFIG.stat().st_mode&0o077==0
    monkeypatch.setenv('N2SF_BROWSER_PYTHON','/explicit/python')
    assert cli.runtime(False)[0]=='/explicit/python'


def test_browser_requires_consent(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin,'isatty',lambda:False)
    assert cli.main(['browser','--demo'])==1
    assert cli.main(['browser'])==1


@pytest.mark.parametrize('hybrid',[False,True])
@pytest.mark.parametrize('routes',[False,True])
def test_browser_one_command(monkeypatch,hybrid,routes):
    monkeypatch.setattr(cli,'ask_consent',lambda _:None)
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:cli.MODEL)
    monkeypatch.setattr(cli,'environment',lambda require=True:{})
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    monkeypatch.setenv('WSL_DISTRO_NAME','test')
    monkeypatch.setattr(cli.shutil,'which',lambda _: '/bin/mock')
    calls=[]
    def launch(args,**kwargs):
        calls.append(args);return SimpleNamespace(wait=lambda **_:0,poll=lambda:0)
    monkeypatch.setattr(cli.subprocess,'Popen',launch)
    assert cli.main(['browser','--demo','--local-model']+(['--hybrid'] if hybrid else [])+(['--route-diagnostics'] if routes else []))==0
    assert len(calls)==1 and '--track-b-demo' in calls[0] and ('--hybrid' in calls[0])==hybrid
    assert ('--route-diagnostics' in calls[0])==routes


def test_browser_interrupt_requests_graceful_stop(monkeypatch):
    monkeypatch.setattr(cli,'ask_consent',lambda _:None)
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:cli.MODEL)
    monkeypatch.setattr(cli,'environment',lambda require=True:{})
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    monkeypatch.setenv('WSL_DISTRO_NAME','test')
    monkeypatch.setattr(cli.shutil,'which',lambda _: '/bin/mock')
    calls=[]; stopped=[False]
    class Process:
        def wait(self,**kw):
            if not stopped[0]: raise KeyboardInterrupt
            return 0
        def poll(self):return 0 if stopped[0] else None
    monkeypatch.setattr(cli.subprocess,'Popen',lambda *a,**kw:Process())
    def stop(*a,**kw): calls.append(a);stopped[0]=True
    monkeypatch.setattr(cli,'browser_script',stop)
    with pytest.raises(KeyboardInterrupt):cli.browser(argparse.Namespace(demo=True,accept_demo_risk=True,hybrid=False,local_model=True))
    assert calls==[('stop',)]


def test_paid_doctor_uses_private_key_without_network(tmp_path,monkeypatch,capsys):
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:pytest.fail('unexpected local fallback'))
    monkeypatch.setenv('HOME',str(tmp_path))
    monkeypatch.delenv('OPENAI_API_KEY',raising=False)
    assert cli.main(['doctor'])==1
    key=tmp_path/'.config/n2sf/openai.key'
    key.parent.mkdir(parents=True)
    key.write_text('synthetic-file-secret')
    key.chmod(0o644)
    assert cli.main(['doctor'])==1
    key.chmod(0o600)
    assert cli.main(['doctor'])==0
    monkeypatch.setenv('OPENAI_API_KEY','')
    assert cli.main(['doctor'])==1
    monkeypatch.setenv('OPENAI_API_KEY','s'*4097)
    assert cli.main(['doctor'])==1
    monkeypatch.setenv('OPENAI_API_KEY','synthetic-env-secret')
    assert cli.paid_model()[1]=='synthetic-env-secret'
    output=capsys.readouterr()
    assert 'OpenAI model' in output.out and 'synthetic-' not in output.out+output.err


def test_local_doctor_does_not_load_paid_engine(monkeypatch,capsys):
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'paid_engine',lambda:pytest.fail('unexpected paid engine'))
    monkeypatch.setattr(cli,'ollama_model',lambda:'qwen3:14b')
    assert cli.main(['doctor','--local-model'])==0
    assert 'qwen3:14b' in capsys.readouterr().out


def test_browser_requires_specific_paid_consent(monkeypatch,capsys):
    monkeypatch.setattr(cli,'dashboard_ready',lambda:True)
    monkeypatch.setattr(cli,'check_runtime',lambda:pytest.fail('unexpected boot'))
    assert cli.main(['browser','--demo','--accept-demo-risk'])==1
    assert '--accept-paid-api' in capsys.readouterr().err
    assert cli.main(['browser','--demo','--hybrid'])==1
    assert '--local-model' in capsys.readouterr().err


def test_paid_browser_no_secret_in_arguments_or_child_env(monkeypatch,capsys):
    monkeypatch.setenv('OPENAI_API_KEY','synthetic-env-secret')
    monkeypatch.setenv('WSL_DISTRO_NAME','Ubuntu-24.04')
    monkeypatch.setenv('LLM_MODEL','qwen3:14b')
    monkeypatch.setattr(cli,'dashboard_ready',lambda:True)
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:pytest.fail('unexpected local fallback'))
    monkeypatch.setattr(cli,'runtime',lambda *_:('/engine','/proxy'))
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    monkeypatch.setattr(cli.shutil,'which',lambda _:'/bin/mock')
    refs=[]
    def launch(args,env,**kwargs):
        assert 'OPENAI_API_KEY' not in env
        assert 'synthetic-env-secret' not in repr(args)
        assert env['LLM_MODEL']==cli.paid_model()[0]
        pid,fd=args[args.index('--paid-key-ref')+1].split(':')
        refs.append(Path('/proc')/pid/'fd'/fd)
        assert refs[0].read_text()=='synthetic-env-secret'
        return SimpleNamespace(wait=lambda:0,poll=lambda:0)
    monkeypatch.setattr(cli.subprocess,'Popen',launch)
    assert cli.main(['browser','--demo','--accept-demo-risk','--accept-paid-api'])==0
    assert len(refs)==1 and not refs[0].exists()
    output=capsys.readouterr()
    assert '유료 OpenAI API' in output.out and 'synthetic-env-secret' not in output.out+output.err
    assert cli.paid_engine().MODEL in output.out and '여러 번' in output.out
    assert str(cli.paid_engine().ledger.MAX_CALLS) in output.out


def test_paid_decision_server_does_not_start_local_model(tmp_path,monkeypatch):
    monkeypatch.setenv('N2SF_BROWSER_STATE',str(tmp_path))
    monkeypatch.setenv('N2SF_ADMIN_DATABASE_URL','')
    monkeypatch.setenv('OPENAI_API_KEY','synthetic-key')
    model,key=cli.paid_model()
    monkeypatch.setenv('LLM_MODEL',model)
    (tmp_path/'engine.token').write_text('e'*64)
    (tmp_path/'ui-preflight.token').write_text('u'*64)
    spec=importlib.util.spec_from_file_location('browser_boot',ROOT/'browser-mode/engine.py')
    server=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    server.AuditStore(tmp_path).configure('test-admin','synthetic-only-password')
    monkeypatch.setitem(cli.sys.modules,'serve_browser_decision',None)
    monkeypatch.delenv('OPENAI_API_KEY')
    monkeypatch.delenv('N2SF_PAID_KEY_REF',raising=False)
    with pytest.raises(ValueError,match='missing_paid_session'):
        server.decision_app()
    with ExitStack() as stack:
        monkeypatch.setenv('N2SF_PAID_KEY_REF',cli.paid_key_ref(stack,key))
        app=server.decision_app()
    assert os.environ['OPENAI_API_KEY']==key
    assert not hasattr(app.state,'browser_analysis')
    from paid_bridge import PaidBridge
    assert isinstance(app.state.live_pilot.bridge,PaidBridge)
    app.state.protection=SimpleNamespace(refresh=lambda:False,paused=False)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://localhost') as client:
            assert (await client.get('/health')).status_code==401
            client.headers['X-N2SF-Proxy-Token']='e'*64
            assert (await client.post('/ui-preflight',json={})).status_code==403
            monkeypatch.setattr(server,'integration_enabled',lambda _:True)
            assert (await client.get('/health')).json()['decision_mode']=='openai'
            assert (await client.post('/decisions',json={})).json()['action']=='HOLD'
            assert (await client.post('/decisions',content='text')).status_code==415
            assert (await client.post('/ui-release',headers={'Origin':'https://chatgpt.com'},json={})).status_code==403
            assert (await client.post('/ui-preflight',json={})).status_code==401
    asyncio.run(run())
