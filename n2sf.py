#!/usr/bin/env python3
"""N2SF command-line entry point. Run `python3 n2sf.py --help`."""
from __future__ import annotations

import argparse
from collections import deque
from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / '.n2sf-runtime.json'
STATE = Path.home() / '.local/state/n2sf-browser' / hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:16]
MODEL = 'qwen3:4b-instruct-2507-q4_K_M'
DASHBOARD = 'http://127.0.0.1:28883/'


class CLIError(Exception):
    """An actionable failure, not a Python traceback."""


def executable(path):
    return bool(path and Path(path).is_file() and os.access(path, os.X_OK))


def load_config():
    if not CONFIG.exists():
        return {}
    try:
        data = json.loads(CONFIG.read_text())
        if not isinstance(data, dict) or set(data) - {'python','mitmdump'}:
            raise ValueError
        if any(not isinstance(v, str) or not Path(v).is_absolute() for v in data.values()):
            raise ValueError
        return data
    except (ValueError, OSError):
        raise CLIError('Invalid .n2sf-runtime.json; run configure again.') from None


def runtime(require=True):
    cfg = load_config()
    py = (os.environ.get('N2SF_BROWSER_PYTHON') or os.environ.get('N2SF_DEMO_PYTHON')
          or cfg.get('python') or str(ROOT/'.venv/bin/python'))
    mitm = (os.environ.get('N2SF_BROWSER_MITMDUMP') or os.environ.get('N2SF_VERIFY_MITMDUMP')
            or cfg.get('mitmdump') or str(ROOT/'.proxy-venv/bin/mitmdump'))
    if require and not (executable(py) and executable(mitm)):
        raise CLIError('Runtime missing. Run setup once, or configure existing Python/mitmdump paths.')
    return py, mitm


def environment(require=True):
    py, mitm = runtime(require)
    return {**child_environment(), 'N2SF_BROWSER_PYTHON':py, 'N2SF_DEMO_PYTHON':py,
            'N2SF_BROWSER_MITMDUMP':mitm, 'N2SF_VERIFY_MITMDUMP':mitm,
            'N2SF_BROWSER_ANALYSIS_TIMEOUT':'180','LLM_TIMEOUT_SECONDS':'150',
            'LLM_READ_TIMEOUT_SECONDS':'140','PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1'}


def child_environment():
    return {k:v for k,v in os.environ.items() if k not in ('OPENAI_API_KEY','N2SF_PAID_KEY_REF')}


def command(args, *, env=None, check=True, capture=False, timeout=None, **kwargs):
    return subprocess.run([str(a) for a in args], cwd=ROOT, env=child_environment() if env is None else env, check=check,
                          text=True, capture_output=capture, timeout=timeout, **kwargs)


def browser_script(*args, env=None, **kw):
    return command(['bash',ROOT/'browser.sh',*args], env=env or environment(False), **kw)


def browser_status():
    result=browser_script('status',capture=True,check=False,timeout=5)
    if result.returncode:
        raise CLIError('Browser status check failed: '+result.stdout.strip()[:300])
    return json.loads(result.stdout)


def ollama_model():
    # Do not honor system HTTP proxies for the local health check.
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    model=os.environ.get('LLM_MODEL',MODEL)
    try:
        with opener.open('http://127.0.0.1:11434/api/tags', timeout=4) as response:
            names={m.get('name',m.get('model')) for m in json.load(response)['models']}
    except (OSError, ValueError, KeyError, TypeError):
        raise CLIError('Local Ollama not ready. Start Ollama on 127.0.0.1:11434.') from None
    if model not in names:
        raise CLIError(f'Local model missing: {model}. Run: ollama pull {model}')
    return model


def paid_engine():
    sys.path.insert(0, str(ROOT / 'stack/security-engine/src'))
    try:
        from security_engine.engines.combination import live
        return live
    finally:
        sys.path.pop(0)


def paid_model():
    live = paid_engine()
    try:
        if 'OPENAI_API_KEY' not in os.environ:
            file = Path.home()/'.config/n2sf/openai.key'
            info = file.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise CLIError('~/.config/n2sf/openai.key must be a private file owned by this user (chmod 600).')
        key = live._key()
        if len(key) > 4096:
            raise CLIError('OpenAI 키 길이를 확인하세요.')
        return live.MODEL, key
    except (ValueError, OSError):
        raise CLIError('OpenAI 키를 확인하세요. WSL에서 OPENAI_API_KEY 또는 ~/.config/n2sf/openai.key 를 설정하세요.') from None


def paid_key_ref(stack, key):
    # Windows relaunches WSL. Pass only a reference to an anonymous Linux file.
    fd = os.memfd_create('n2sf-openai')
    stream = stack.enter_context(os.fdopen(fd, 'wb'))
    os.fchmod(fd, 0o600)
    stream.write(key.encode('ascii'))
    stream.flush()
    return f'{os.getpid()}:{fd}'


def check_runtime():
    py, mitm = runtime()
    probe=command([py,'-c','import sys; assert sys.version_info[:2]==(3,12); import fastapi, pydantic, sqlalchemy, httpx, uvicorn, argon2, cryptography'],capture=True,check=False,timeout=15)
    if probe.returncode:
        raise CLIError('Engine requires Python 3.12 and its dependencies. Run setup or configure.')
    proxy_probe=command([str(Path(mitm).with_name('python')),'-c','import mitmproxy'],capture=True,check=False,timeout=15)
    if proxy_probe.returncode:
        raise CLIError('Proxy environment is incomplete. Run setup or configure.')


def configure(args):
    values={'python':str(Path(args.python).expanduser().absolute()), 'mitmdump':str(Path(args.mitmdump).expanduser().absolute())}
    if not all(executable(v) for v in values.values()):
        raise CLIError('Both paths must be executable files.')
    if CONFIG.is_symlink(): raise CLIError('Unsafe runtime configuration path.')
    temp=CONFIG.with_suffix('.tmp')
    fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f: json.dump(values,f,indent=2)
    os.replace(temp,CONFIG)
    print('[OK] Runtime configuration saved locally.')


def setup(args):
    uv=shutil.which('uv')
    if not uv: raise CLIError('Install uv first (https://docs.astral.sh/uv/).')
    for name,req in (('.venv','stack/TEAM-REQUIREMENTS.txt'),('.proxy-venv','stack/proxy/requirements.txt')):
        target=ROOT/name
        if target.is_symlink(): raise CLIError(f'Unsafe environment directory: {name}')
        if not executable(target/'bin/python'):
            command([uv,'venv','--python','3.12',target])
        command([uv,'pip','install','--python',target/'bin/python','-r',ROOT/req])
    command([uv,'pip','install','--python',ROOT/'.venv/bin/python','-r',ROOT/'browser-mode/requirements.txt'])
    configure(argparse.Namespace(python=str(ROOT/'.venv/bin/python'),mitmdump=str(ROOT/'.proxy-venv/bin/mitmdump')))
    print('[OK] Python environments installed. Run setup-dlp and configure the Browser Mode administrator and OpenAI key.')


def doctor(args):
    py,mitm=runtime(False)
    print(f'Engine Python : {py} ({"OK" if executable(py) else "missing"})')
    print(f'Proxy runtime : {mitm} ({"OK" if executable(mitm) else "missing"})')
    print('WSL/Windows  : '+('OK' if os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe') and shutil.which('wslpath') else 'unavailable (Browser Mode requires WSL)'))
    check_runtime()
    if args.local_model:
        print('Ollama model : '+ollama_model())
    else:
        print('OpenAI model : '+paid_model()[0]+' (key configured, API not contacted)')
    print('[OK] Runtime checks passed (Chrome and CA not tested).')


def pilot(*args, env=None, check=True):
    return command([sys.executable,ROOT/'browser-mode/pilot_switch.py',*args],env=env,check=check,timeout=10)


def ask_consent(args):
    if not args.demo:
        raise CLIError('Browser Mode is currently synthetic-demo only. Use browser --demo.')
    if not dashboard_ready():
        raise CLIError('원문을 암호화할 관리자 계정이 필요합니다. 먼저 python3 n2sf.py dashboard-admin --user admin 을 실행하세요.')
    print('Browser Mode — synthetic external exercise only.\n'
          'Temporary CA trust affects the entire current Windows user.\n'
          'Chrome uses a dedicated, reusable profile. Sign-in data and the extension persist.\n'
          'Chrome automatically starts the Windows Native Messaging host for this session.\n'
          'Loss of the verified extension connection blocks ChatGPT.\n'
          '제출한 질문 원문과 첨부 이름, 추출 내용은 암호화해 보관하며 관리자가 열람할 수 있습니다.\n'
          '관리자 점검 시간에는 검사와 원문 기록이 중지됩니다.\n'
          'The normal opaque session-control payload may be forwarded unchanged; it is not DLP verified.\n'
          'Use only invented data. Never enter real confidential or personal information.')
    if not args.local_model:
        live = paid_engine()
        print(f'유료 OpenAI API로 보안등급 분류와 정보결합 탐지를 수행합니다. 모델은 {live.MODEL}입니다.\n'
              '질문, 이전 전송 이력, 첨부 파일명과 추출문이 외부로 전송될 수 있습니다. 가상 자료만 사용하세요.\n'
              '한 질문에 여러 번 호출할 수 있으며, 차단 또는 보류한 질문도 분석 비용이 발생할 수 있습니다.\n'
              f'WSL 사용자별 누적 한도는 {live.ledger.MAX_CALLS}회, 예상 비용 {live.ledger.MAX_USD / 1_000_000:g}달러입니다.')
        if args.accept_demo_risk and not args.accept_paid_api:
            raise CLIError('유료 API 자동 실행에는 --accept-demo-risk 와 --accept-paid-api 동의가 모두 필요합니다.')
    if args.accept_demo_risk:
        return
    if not sys.stdin.isatty() or input('Accept these conditions and start? [y/N] ').strip().lower() not in ('y','yes'):
        raise CLIError('Consent not given. No CA or network settings changed.')


def stop_browser(env):
    # Disable new grants before the original owned-CA/session cleanup.
    pilot('disable',env=env,check=False)
    browser_script('stop',env=env,timeout=110)
    if browser_status()['running']:
        raise CLIError('Browser supervisor still running; use recover after closing demo Chrome.')


def browser(args):
    if args.hybrid and not args.local_model:
        raise CLIError('--hybrid requires --local-model in Browser Mode.')
    ask_consent(args)
    if not (os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe') and shutil.which('wslpath')):
        raise CLIError('Browser Mode requires Windows Chrome and working WSL interoperability.')
    check_runtime()
    model, key = (ollama_model(), None) if args.local_model else paid_model()
    env=environment()
    env['LLM_MODEL']=model
    if browser_status()['running']:
        raise CLIError('Browser Mode is already running. Use status or stop.')
    if active_local(): raise CLIError('Stop Local Mode first.')
    print(f'[OK] Model: {model}\nDashboard: {DASHBOARD}',flush=True)
    # Existing PowerShell remains the CA and browser lifecycle owner. A separate
    # process session lets Ctrl+C trigger graceful cleanup, not kill PowerShell.
    # Only the Windows owner activates the integration, after its own server
    # readiness check. Avoid enabling another process's session by polling.
    flags=['--track-b-demo'] + (['--hybrid'] if args.hybrid else [])
    if getattr(args,'route_diagnostics',False):
        flags.append('--route-diagnostics')
    with ExitStack() as stack:
        if key:
            flags.extend(['--paid-key-ref',paid_key_ref(stack,key)])
        run_browser(flags, env)


def run_browser(flags, env):
    proc=subprocess.Popen(['bash',str(ROOT/'browser.sh'),'demo','--accept-temporary-user-trust',*flags],cwd=ROOT,env=env,start_new_session=True)
    try:
        code=proc.wait()
        if code: raise CLIError(f'Browser session ended (exit {code}). Check status/recover.')
    finally:
        if proc.poll() is None:
            # Windows supervisor retains certificate ownership and cleanup.
            try:
                browser_script('stop',env=env,timeout=110)
                proc.wait(timeout=110)
            except (subprocess.SubprocessError, OSError):
                print('Cleanup not confirmed. Close demo Chrome, then run: python3 n2sf.py recover',file=sys.stderr)
                raise


def process_stamp(pid, script):
    if type(pid) is not int or pid<2: return None
    try:
        args=Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        fields=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
        if fields[0]!='Z' and os.fsencode(script) in args: return fields[19]
    except (OSError,IndexError): pass
    return None


def active_local():
    runs=ROOT/'runs'; active=[]
    if runs.is_symlink(): raise CLIError('Unsafe runs folder.')
    for folder in runs.glob('run-*'):
        try:
            if folder.is_symlink() or folder.stat().st_uid!=os.getuid() or folder.stat().st_mode & 0o077: continue
            data=json.loads((folder/'active.json').read_text())
            if process_stamp(data['pid'],ROOT/'demo_cli.py')==data['started'] and data['started']:
                active.append((folder,data))
        except (OSError,ValueError,KeyError,TypeError): continue
    return active


def local(args):
    check_runtime(); model=ollama_model(); env=environment()
    if browser_status()['running'] or active_local(): raise CLIError('An N2SF session is already running. Stop it first.')
    env['N2SF_TRACK_B_GENERAL']='1'
    env['N2SF_TRACK_B_HYBRID']='1' if args.hybrid else '0'
    env['N2SF_SINGLE_CLI']='1'
    py=env['N2SF_DEMO_PYTHON']
    print(f'Local synthetic exercise | {model}',flush=True)
    proc=subprocess.Popen([py,str(ROOT/'demo_cli.py'),'--dashboard-port',str(args.port)],cwd=ROOT,env={**env,'PYTHONPATH':str(ROOT/'stack/security-engine/src')+':'+str(ROOT/'stack/security-engine/scripts')},start_new_session=True,stdin=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+90; session=None
        while proc.poll() is None:
            session=next((p.name for p,d in active_local() if d['pid']==proc.pid),None)
            if session: break
            if time.monotonic()>=deadline: raise CLIError('Local Mode startup timeout.')
            time.sleep(.3)
        if not session: raise CLIError('Local Mode did not start.')
        print(f'[READY] http://127.0.0.1:{args.port}/ | /exit to stop.',flush=True)
        while proc.poll() is None:
            try: prompt=input('n2sf > ')
            except EOFError: break
            if prompt.strip()=='/exit': break
            if not prompt.strip(): continue
            command(['bash',ROOT/'demo.sh','--send','--session',session],env=env,input=prompt+'\n',check=False)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=30)
            except subprocess.TimeoutExpired: raise CLIError('Local cleanup not confirmed; check status.')


def reset_logs(args):
    if active_local():
        raise CLIError('시연을 종료한 뒤 다시 실행하세요. 종료 명령은 python3 n2sf.py stop 입니다.')
    result = browser_script('reset-logs', capture=True, check=False)
    if not result.stdout.strip():
        raise CLIError(result.stderr.strip() or '대시보드 기록 초기화 결과를 확인할 수 없습니다.')
    data = json.loads(result.stdout)
    if result.returncode:
        raise CLIError(data.get('error', '대시보드 기록 초기화에 실패했습니다.'))
    if data['backup']:
        print('[OK] 대시보드 기록을 초기화했습니다. 백업 위치:', data['backup'])
    else:
        print('[OK] 초기화할 대시보드 기록이 없습니다.')


def admin_password(args):
    if os.name != 'posix':
        raise CLIError('WSL 터미널에서 python3 n2sf.py admin-password 를 실행하세요.')
    sys.path.insert(0, str(ROOT / 'browser-mode'))
    try:
        from admin_password import configure_password
    finally:
        sys.path.pop(0)
    configure_password(STATE)


def dashboard_ready():
    path = STATE / 'audit.sqlite3'
    if not path.is_file() or path.is_symlink():
        return False
    from contextlib import closing
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        return db.execute('SELECT 1 FROM administrator WHERE id=1 AND public_key IS NOT NULL').fetchone() is not None


def install_dlp(args):
    py, _ = runtime()
    target = Path(py).parent.parent
    if not (target/'pyvenv.cfg').is_file():
        raise CLIError('전용 Python 가상 환경에서만 설치할 수 있습니다.')
    requirements = ROOT/'browser-mode/requirements.txt'
    if shutil.which('uv'):
        command(['uv','pip','install','--python',py,'-r',requirements])
    else:
        command([py,'-m','pip','install','-r',requirements])
    command([py, ROOT/'browser-mode/setup_dlp.py'],env=environment())


def console_setup(args):
    py, _ = runtime()
    command_args = [py, ROOT/'browser-mode/audit_store.py', STATE, args.mode]
    if args.mode == 'register-pc':
        if browser_status()['running']:
            raise CLIError('배정자 변경 전 브라우저 모드를 종료하세요.')
        command_args.extend(['--name', args.name, '--department', args.department])
    else:
        command_args.extend(['--user', args.user])
    command(command_args, env=environment())


def status(args):
    s=browser_status()
    print('Browser Mode : '+('ready' if s['ready'] else 'starting' if s['running'] else 'stopped'))
    if s['running']:
        print('Decision     : '+s['decision_mode']+'\nDashboard    : '+DASHBOARD)
        protection = 'active' if s.get('protected') else 'paused by administrator' if s.get('paused') else 'not verified'
        print('Protection   : '+protection)
    for folder,row in active_local(): print(f'Local Mode   : {folder.name} | http://127.0.0.1:{row["dashboard_port"]}/')
    if not active_local(): print('Local Mode   : stopped')
    if os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe'):
        browser_script('session-status',timeout=15)


def admin_log():
    path = STATE / 'protection.sqlite3'
    rows = []
    if path.is_file() and not path.is_symlink():
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_changes'").fetchone():
                rows = db.execute('SELECT requested_at,operation,result FROM admin_changes ORDER BY id DESC LIMIT 30').fetchall()
    if not rows:
        print('서버에 기록된 검사 전환 요청이 없습니다. 확장과 보호 연결을 확인하세요.')
        return
    labels = {'ok':'성공', 'wrong_password':'확장 전용 비밀번호 불일치', 'setup_required':'비밀번호 미등록',
              'rate_limited':'입력 횟수 초과', 'state_changed':'보호 상태 변경',
              'admin_unavailable':'비밀번호 설정 확인 실패'}
    print('한국 시각 | 전환 요청 | 결과')
    for at, operation, code in rows:
        stamp = datetime.fromisoformat(at).astimezone(timezone(timedelta(hours=9)))
        name = {'disable':'3분 중지', 'enable':'다시 시작'}.get(operation, '확인 불가')
        print(f"{stamp:%Y-%m-%d %H:%M:%S} | {name} | {labels.get(code, '확인 불가')}")


def browser_log(args):
    """Read the last proxy events without loading a CA, model, or user profile."""
    if args.admin:
        return admin_log()
    routes_enabled=args.routes or args.login
    log=STATE/('route-diagnostics.jsonl' if routes_enabled else 'proxy-events.jsonl')
    if not log.is_file():
        print('현재 프로젝트의 프록시 기록이 없습니다.')
        return
    stages={'auth':'로그인 인증','consent':'쿠키 설정','read':'조회','session':'접속','prepare':'전송 준비','conversation':'질문 제출','other':'기타',
            'file':'파일 전송','audio':'음성 전송'}
    routes={'account':'계정 확인','profile':'내 정보','history':'대화 조회','page':'기본 화면',
            'message_list':'메시지 목록 조회','login_start':'로그인 시작',
            'login_social':'외부 계정 로그인 시작','login_callback':'로그인 복귀',
            'login_control':'인증 준비','login_unknown':'미확인 인증 경로','cookie_consent':'쿠키 설정',
            'assets':'화면 파일','login_status':'로그인 상태','models':'모델 목록','other_api':'기타 API',
            'session':'접속','prepare':'전송 준비','conversation':'대화','other':'기타',
            'screen':'화면 조회','file':'파일 전송','audio':'음성 전송'}
    history={'/backend-api/conversations':'대화 목록','/backend-api/conversations/<segment>':'대화 목록 관련 조회',
             '/c/<segment>':'대화 페이지','/backend-api/conversation/<segment>':'개별 대화 조회',
             '/backend-api/f/conversation/<segment>':'개별 대화 조회'}
    features={'dots':'Dot','projects':'프로젝트 관련','plugins':'플러그인 관련',
              'history':'대화 관련','preferences':'화면 설정','telemetry':'사용 통계',
              'workspace':'작업 공간 관련','assistant':'도우미 관련'}
    read_issues={'invalid_path':'경로 형식 오류','input_path':'조회로 확인할 수 없는 경로',
                 'reference_context':'리소스 조회 조건 불일치',
                 'conversation_reference':'대화 번호 형식 미확인','missing_fetch_context':'브라우저 조회 정보 누락',
                 'direct_navigation':'직접 이동 경로 미확인','other_origin':'외부 출처',
                 'resource_type':'화면 파일 형식 불일치','fetch_context':'요청 용도 미확인'}
    issues={'unverified_origin':'요청 출처 미확인','query_size':'조회 조건 길이 오류',
            'invalid_or_duplicate_field':'조건 형식 오류 또는 중복','timezone_range':'시간대 범위 오류',
            'option_range':'조회 옵션 값 오류','unknown_option':'옵션 이름 형식 오류',
            'input_field':'사용자 입력 항목 포함','count_range':'수량 범위 오류','reference_format':'식별자 형식 오류',
            'multiple_selectors':'표시 옵션 중복','missing_pagination':'목록 범위 또는 정렬 조건 누락',
            'unverified_option':'용도를 확인하지 못한 옵션'}
    outcomes={'NOT_FORWARDED':'전송 안 됨','RELEASE_AUTHORIZED':'전송 승인',
              'UPSTREAM_HEADERS':'외부 응답 시작','UPSTREAM_RESPONDED':'외부 응답 완료',
              'UPSTREAM_UNCONFIRMED':'외부 응답 미확인','DIAGNOSTIC_ERROR':'진단 기록 실패',
              'STARTED':'경로 진단 시작'}
    print('한국 시각 | 단계 | 전송 결과 | HTTP | 사유')
    with log.open(encoding='utf-8',errors='replace') as f:
        if args.login:
            # A page load can add hundreds of unrelated events after a login attempt.
            lines=deque(maxlen=50)
            for line in f:
                try:
                    event=json.loads(line)
                except ValueError:
                    continue
                if not isinstance(event,dict):
                    continue
                if event.get('outcome')=='STARTED':
                    lines.clear()
                elif event.get('category') == 'cookie_consent' or str(event.get('category')).startswith('login_'):
                    lines.append(line)
            if not lines:
                print('최근 진단에 로그인 기록이 없습니다. --route-diagnostics 설정을 확인하세요.')
                return
        else:
            lines=deque(f,50 if args.routes else 25)
        if args.routes and not args.login:
            for i in range(len(lines)-1,-1,-1):
                try:
                    if json.loads(lines[i]).get('outcome')=='STARTED':
                        lines=list(lines)[i:]
                        break
                except (ValueError,AttributeError):
                    continue
        for line in lines:
            try:
                row=json.loads(line)
                stamp=datetime.fromisoformat(row['timestamp']).astimezone(timezone(timedelta(hours=9)))
                stage=stages.get(row.get('stage'),'미분류')
                outcome=outcomes[row['outcome']]
                if routes_enabled:
                    category=routes.get(row.get('category'),'기타')
                    if row.get('category')=='history':
                        category=history.get(row.get('path_shape'),category)
                    elif row.get('category') in ('other_api','screen','other'):
                        category=features.get(row.get('feature'),category)
                    method=row.get('method','')
                    method=method if method in ('GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS') else ''
                    stage='진단' if row['outcome']=='STARTED' else f'{method} {category}'.strip()
                    if row.get('tilde_reference') is True:
                        stage += ' (~ 참조)'
                    if row.get('read_issue') in read_issues:
                        stage += ' ' + read_issues[row['read_issue']]
                    if row.get('has_query'):
                        stage += ' (조회 조건 거절)' if row.get('path_only_policy')=='read' and row.get('policy')=='deny' else ' (조건 있음)'
                        if row.get('query_issue') in issues:
                            stage += ' ' + issues[row['query_issue']]
            except (ValueError,KeyError,TypeError,OverflowError):
                print('형식이 맞지 않는 기록 1건을 건너뛰었습니다.')
                continue
            status=row.get('local_status' if not routes_enabled and row['outcome']=='NOT_FORWARDED' else 'status')
            if type(status) is not int or not 100<=status<=599: status='-'
            codes=[row.get('reason_code'),row.get('detail_code')]
            reason=' / '.join(c for c in codes if isinstance(c,str) and re.fullmatch(r'[a-z][a-z0-9_]{0,63}',c))
            print(f'{stamp:%m-%d %H:%M:%S} | {stage} | {outcome} | {status} | {reason or "-"}')


def stop(args):
    for _,row in active_local():
        if process_stamp(row['pid'],ROOT/'demo_cli.py')==row['started']:
            os.kill(row['pid'],signal.SIGTERM)
    deadline=time.monotonic()+30
    while active_local() and time.monotonic()<deadline: time.sleep(.2)
    if active_local(): raise CLIError('Local Mode cleanup not confirmed.')
    stop_browser(environment(False))
    print('[OK] N2SF stopped.')


def recover(args):
    pilot('disable',check=False)
    browser_script('recover',timeout=110)


def verify(args):
    command(['bash',ROOT/'verify.sh',*(['--native-dom'] if args.native_dom else [])],env=environment())


def main(argv=None):
    parser=argparse.ArgumentParser(prog='n2sf',description='N2SF | LLM information-flow control (MVP)')
    sub=parser.add_subparsers(dest='mode',required=True)
    p=sub.add_parser('browser',help='Start Chrome, paid OpenAI analysis, proxy and administrator dashboard')
    p.add_argument('--demo',action='store_true',help='Use only authorized synthetic data')
    p.add_argument('--route-diagnostics',action='store_true',help='Record redacted route outcomes for this demo only')
    p.add_argument('--accept-demo-risk',action='store_true',help='Consent to temporary CA and native host, persistent demo profile and unverified session control')
    p.add_argument('--accept-paid-api',action='store_true',help='Consent to billable OpenAI review of synthetic inputs and prior history')
    p.add_argument('--local-model',action='store_true',help='Use the legacy local Ollama analyzer instead of the paid API')
    p.add_argument('--hybrid',action='store_true',help='Enable extra semantic review with --local-model')
    p.set_defaults(handler=browser)
    p=sub.add_parser('local',help='Interactive local synthetic receiver and dashboard in one terminal')
    p.add_argument('--hybrid',action='store_true');p.add_argument('--port',type=int,default=28883);p.set_defaults(handler=local)
    p=sub.add_parser('browser-log',help='Show browser proxy events without prompt text or IDs')
    p.add_argument('--admin',action='store_true',help='Show recent inspection pause and resume results')
    p.add_argument('--routes',action='store_true',help='Show recent redacted route outcomes from the latest diagnostic run')
    p.add_argument('--login',action='store_true',help='Show login and cookie consent outcomes from the latest diagnostic run')
    p.set_defaults(handler=browser_log)
    sub.add_parser('reset-logs',help='Back up and clear dashboard demo records while the demo is stopped',
                   description='시연 종료 후 대시보드 기록을 백업하고 초기화합니다. 관리자 계정, PC 등록, 감사 기록은 유지합니다.').set_defaults(handler=reset_logs)
    sub.add_parser('admin-password',help='Set or change the Browser Mode administrator password in WSL').set_defaults(handler=admin_password)
    sub.add_parser('setup-dlp',help='Install Browser Mode libraries, JDoc and offline multilingual OCR and speech models').set_defaults(handler=install_dlp)
    p=sub.add_parser('dashboard-admin',help='Create or update the local dashboard administrator')
    p.add_argument('--user',required=True);p.set_defaults(handler=console_setup)
    p=sub.add_parser('register-pc',help='Assign this installation to a person and department')
    p.add_argument('--name',required=True);p.add_argument('--department',required=True);p.set_defaults(handler=console_setup)
    p=sub.add_parser('configure',help='Reuse an existing Python 3.12 and proxy environment')
    p.add_argument('--python',required=True);p.add_argument('--mitmdump',required=True);p.set_defaults(handler=configure)
    p=sub.add_parser('verify',help='Run regression tests');p.add_argument('--native-dom',action='store_true');p.set_defaults(handler=verify)
    p=sub.add_parser('doctor',help='Check the runtime and API key configuration without sending data')
    p.add_argument('--local-model',action='store_true',help='Check local Ollama instead of the paid API')
    p.set_defaults(handler=doctor)
    for name,fn,help_text in [('setup',setup,'Install pinned Python dependencies using uv'),('status',status,'Show owned session status'),('stop',stop,'Gracefully stop owned sessions'),('recover',recover,'Recover the owned temporary Windows CA')]:
        sub.add_parser(name,help=help_text).set_defaults(handler=fn)
    args=parser.parse_args(argv)
    try:
        args.handler(args);return 0
    except KeyboardInterrupt:
        print('\nStopped by user. Check `python3 n2sf.py status` for cleanup.',file=sys.stderr);return 130
    except (CLIError,subprocess.SubprocessError,OSError,ValueError,sqlite3.Error) as exc:
        print('[ERROR] '+str(exc),file=sys.stderr);return 1


if __name__=='__main__':
    sys.exit(main())
