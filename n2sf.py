#!/usr/bin/env python3
"""N2SF command-line entry point. Run `python3 n2sf.py --help`."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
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
    return {**os.environ, 'N2SF_BROWSER_PYTHON':py, 'N2SF_DEMO_PYTHON':py,
            'N2SF_BROWSER_MITMDUMP':mitm, 'N2SF_VERIFY_MITMDUMP':mitm,
            'N2SF_BROWSER_ANALYSIS_TIMEOUT':'180','LLM_TIMEOUT_SECONDS':'150',
            'LLM_READ_TIMEOUT_SECONDS':'140','PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1'}


def command(args, *, env=None, check=True, capture=False, timeout=None, **kwargs):
    return subprocess.run([str(a) for a in args], cwd=ROOT, env=env, check=check,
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


def check_runtime():
    py, mitm = runtime()
    probe=command([py,'-c','import sys; assert sys.version_info[:2]==(3,12); import fastapi, pydantic, sqlalchemy, httpx, uvicorn'],capture=True,check=False,timeout=15)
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
    configure(argparse.Namespace(python=str(ROOT/'.venv/bin/python'),mitmdump=str(ROOT/'.proxy-venv/bin/mitmdump')))
    print('[OK] Python environments installed. Start local Ollama and install the required model before running.')


def doctor(args):
    py,mitm=runtime(False)
    print(f'Engine Python : {py} ({"OK" if executable(py) else "missing"})')
    print(f'Proxy runtime : {mitm} ({"OK" if executable(mitm) else "missing"})')
    print('WSL/Windows  : '+('OK' if os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe') and shutil.which('wslpath') else 'unavailable (Browser Mode requires WSL)'))
    check_runtime()
    print('Ollama model : '+ollama_model())
    print('[OK] Runtime checks passed (Chrome and CA not tested).')


def pilot(*args, env=None, check=True):
    return command([sys.executable,ROOT/'browser-mode/pilot_switch.py',*args],env=env,check=check,timeout=10)


def ask_consent(args):
    if not args.demo:
        raise CLIError('Browser Mode is currently synthetic-demo only. Use browser --demo.')
    print('Browser Mode — synthetic external exercise only.\n'
          'Temporary CA trust affects the entire current Windows user.\n'
          'The normal opaque session-control payload may be forwarded unchanged; it is not DLP verified.\n'
          'Use only invented data. Never enter real confidential or personal information.')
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
    ask_consent(args)
    if not (os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe') and shutil.which('wslpath')):
        raise CLIError('Browser Mode requires Windows Chrome and working WSL interoperability.')
    check_runtime(); model=ollama_model(); env=environment()
    if browser_status()['running']:
        raise CLIError('Browser Mode is already running. Use status or stop.')
    if active_local(): raise CLIError('Stop Local Mode first.')
    print(f'[OK] Model: {model}\nDashboard: {DASHBOARD}',flush=True)
    # Existing PowerShell remains the CA and browser lifecycle owner. A separate
    # process session lets Ctrl+C trigger graceful cleanup, not kill PowerShell.
    # Only the Windows owner activates the integration, after its own server
    # readiness check. Avoid enabling another process's session by polling.
    flags=['--track-b-demo'] + (['--hybrid'] if args.hybrid else [])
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
    print(f'Local synthetic exercise · {model}',flush=True)
    proc=subprocess.Popen([py,str(ROOT/'demo_cli.py'),'--dashboard-port',str(args.port)],cwd=ROOT,env={**env,'PYTHONPATH':str(ROOT/'stack/security-engine/src')+':'+str(ROOT/'stack/security-engine/scripts')},start_new_session=True,stdin=subprocess.DEVNULL)
    try:
        deadline=time.monotonic()+90; session=None
        while proc.poll() is None:
            session=next((p.name for p,d in active_local() if d['pid']==proc.pid),None)
            if session: break
            if time.monotonic()>=deadline: raise CLIError('Local Mode startup timeout.')
            time.sleep(.3)
        if not session: raise CLIError('Local Mode did not start.')
        print(f'[READY] http://127.0.0.1:{args.port}/ · /exit to stop.',flush=True)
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


def status(args):
    s=browser_status()
    print('Browser Mode : '+('ready' if s['ready'] else 'starting' if s['running'] else 'stopped'))
    if s['running']: print('Decision     : '+s['decision_mode']+'\nDashboard    : '+DASHBOARD)
    for folder,row in active_local(): print(f'Local Mode   : {folder.name} · http://127.0.0.1:{row["dashboard_port"]}/')
    if not active_local(): print('Local Mode   : stopped')
    if os.environ.get('WSL_DISTRO_NAME') and shutil.which('powershell.exe'):
        browser_script('session-status',check=False,timeout=15)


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
    parser=argparse.ArgumentParser(prog='n2sf',description='N2SF · LLM information-flow control (MVP)')
    sub=parser.add_subparsers(dest='mode',required=True)
    p=sub.add_parser('browser',help='Start Chrome, Track B, proxy and existing dashboard together')
    p.add_argument('--demo',action='store_true',help='Use only authorized synthetic data')
    p.add_argument('--accept-demo-risk',action='store_true',help='Explicit consent to temporary CurrentUser CA and unverified opaque session control')
    p.add_argument('--hybrid',action='store_true',help='Enable additional semantic review')
    p.set_defaults(handler=browser)
    p=sub.add_parser('local',help='Interactive local synthetic receiver and dashboard in one terminal')
    p.add_argument('--hybrid',action='store_true');p.add_argument('--port',type=int,default=28883);p.set_defaults(handler=local)
    p=sub.add_parser('configure',help='Reuse an existing Python 3.12 and proxy environment')
    p.add_argument('--python',required=True);p.add_argument('--mitmdump',required=True);p.set_defaults(handler=configure)
    p=sub.add_parser('verify',help='Run regression tests');p.add_argument('--native-dom',action='store_true');p.set_defaults(handler=verify)
    for name,fn,help_text in [('setup',setup,'Install pinned Python dependencies using uv'),('doctor',doctor,'Check runtime and local model'),('status',status,'Show owned session status'),('stop',stop,'Gracefully stop owned sessions'),('recover',recover,'Recover the owned temporary Windows CA')]:
        sub.add_parser(name,help=help_text).set_defaults(handler=fn)
    args=parser.parse_args(argv)
    try:
        args.handler(args);return 0
    except KeyboardInterrupt:
        print('\nStopped by user. Check `python3 n2sf.py status` for cleanup.',file=sys.stderr);return 130
    except (CLIError,subprocess.SubprocessError,OSError,ValueError) as exc:
        print('[ERROR] '+str(exc),file=sys.stderr);return 1


if __name__=='__main__':
    sys.exit(main())
