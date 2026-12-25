"""WSL-local browser-mode supervisor; no network settings are changed here."""
import argparse
import base64
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

from provider import CONFIG
from session_guard import BACKEND_PORT, CHANNEL_FILE, GUARD_ID, LEASE_FILE, NATIVE_PORT

ROOT = Path(__file__).resolve().parents[1]
STATE = Path.home() / '.local/state/n2sf-browser' / hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:16]
CA = STATE / 'ca'
CERT = CA / 'mitmproxy-ca-cert.cer'
PY = Path(os.environ.get('N2SF_BROWSER_PYTHON', os.environ.get('N2SF_DEMO_PYTHON', str(ROOT/'.venv/bin/python'))))
MITM = Path(os.environ.get('N2SF_BROWSER_MITMDUMP', os.environ.get('N2SF_VERIFY_MITMDUMP', str(ROOT/'.proxy-venv/bin/mitmdump'))))
PID = STATE / 'supervisor.json'
TOKEN = STATE / 'engine.token'
UI_TOKEN = STATE / 'ui-preflight.token'
READY = STATE / 'ready.json'
NATIVE_TOKEN = STATE / CHANNEL_FILE
PORTS = (CONFIG['proxy_port'], CONFIG['decision_port'], CONFIG['dashboard_port'], BACKEND_PORT, NATIVE_PORT)
ENV = {**os.environ, 'N2SF_SESSION_PROTECTED':'1', 'N2SF_BROWSER_STATE':str(STATE), 'PYTHONDONTWRITEBYTECODE':'1','N2SF_BROWSER_INTEGRATED':'1'}
ENV.pop('OPENAI_API_KEY', None)


def setup(*, state_only=False):
    os.umask(0o077)
    directories = (STATE,) if state_only else (STATE, CA)
    for path in directories:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
            raise RuntimeError('unsafe_state_directory')
    if state_only:
        return
    if not TOKEN.exists():
        TOKEN.write_text(secrets.token_hex(32))
    if TOKEN.is_symlink() or TOKEN.stat().st_uid != os.getuid() or TOKEN.stat().st_mode & 0o077:
        raise RuntimeError('unsafe_token_file')


def executable(path):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise RuntimeError('missing_runtime: '+str(path))


def prepare():
    executable(MITM)
    if not CERT.exists() or not (CA/'mitmproxy-ca.pem').exists():
        if any(CA.iterdir()):
            raise RuntimeError('incomplete_ca_directory_do_not_regenerate')
        proxy_python = MITM.parent / 'python'
        executable(proxy_python)
        subprocess.run([str(proxy_python), '-c',
            'from pathlib import Path; import sys; from mitmproxy.certs import CertStore; '
            'CertStore.create_store(Path(sys.argv[1]), "mitmproxy", 2048, organization="N2SF", cn="N2SF Browser Mode CA")',
            str(CA)], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)
    for path in (CERT, CA/'mitmproxy-ca.pem'):
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            raise RuntimeError('unsafe_ca_file')
        path.chmod(0o600)
    # mitmproxy .cer is PEM on some versions: export DER, public certificate only.
    result = subprocess.run(['openssl','x509','-in',str(CERT),'-outform','DER'],capture_output=True)
    if result.returncode:
        result = subprocess.run(['openssl','x509','-inform','DER','-in',str(CERT),'-outform','DER'],capture_output=True,check=True)
    public = result.stdout
    if not public or b'PRIVATE KEY' in public:
        raise RuntimeError('invalid_public_certificate')
    subprocess.run(['openssl','x509','-inform','DER','-checkend','86400','-noout'],input=public,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
    pub = subprocess.run(['openssl','x509','-inform','DER','-pubkey','-noout'],input=public,capture_output=True,check=True).stdout
    key_pub = subprocess.run(['openssl','pkey','-in',str(CA/'mitmproxy-ca.pem'),'-pubout'],capture_output=True,check=True).stdout
    if pub != key_pub: raise RuntimeError('ca_key_mismatch')
    return {'certificate_der_base64':base64.b64encode(public).decode(), 'thumbprint':hashlib.sha1(public).hexdigest().upper()}


def stamp(pid):
    try:
        args = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
        if fields[0] != 'Z' and os.fsencode(Path(__file__).resolve()) in args and b'serve' in args:
            return fields[19]
    except (OSError, IndexError): pass
    return None


def active():
    try:
        data = json.loads(PID.read_text())
        pid = data['pid']
        if type(pid) is int and pid > 1 and stamp(pid) == data['stamp'] and data['stamp'] is not None:
            return pid
    except (OSError, ValueError, KeyError, TypeError): pass
    return None


def port_open(port):
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=.3): return True
    except OSError: return False


def health():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(f"http://127.0.0.1:{CONFIG['decision_port']}/health",headers={'X-N2SF-Proxy-Token':TOKEN.read_text().strip()})
    with opener.open(req,timeout=2) as response:
        return json.load(response)


def status():
    pid = active()
    ready = False
    protected = False
    paused = False
    combination = False
    decision_mode='inspection-only'
    if pid and READY.exists():
        try:
            data = health()
            ready = data['status']=='ready' and port_open(CONFIG['proxy_port']) and port_open(CONFIG['dashboard_port'])
            if 'protected' in data:
                ready = ready and port_open(BACKEND_PORT) and port_open(NATIVE_PORT)
                protected = ready and data['protected'] is True
                paused = ready and data.get('paused') is True
            combination = data['combination_configured'] is True
            decision_mode=data.get('decision_mode','inspection-only')
        except Exception: pass
    return {'running':bool(pid), 'protected':protected, 'paused':paused, 'ready':bool(ready), 'combination_configured':combination,'decision_mode':decision_mode,'proxy_port':CONFIG['proxy_port'],'hosts':CONFIG['hosts']}


def serve():
    children=[]
    key_ref = ENV.pop('N2SF_PAID_KEY_REF', None)
    def terminate(*_): raise SystemExit(0)
    signal.signal(signal.SIGTERM,terminate)
    signal.signal(signal.SIGINT,terminate)
    try:
        executable(PY); executable(MITM)
        prepare()
        if any(port_open(port) for port in PORTS):
            raise RuntimeError('port_in_use')
        # Keep the browser UI capability separate from the native process secret.
        for destination in (UI_TOKEN, NATIVE_TOKEN):
            tmp = STATE / ('session-' + secrets.token_hex(16))
            with tmp.open('x', encoding='ascii') as out:
                out.write(secrets.token_hex(32))
            os.replace(tmp, destination)
        engine = str(ROOT/'browser-mode/engine.py')
        subprocess.run([str(PY),engine,'init'],env=ENV,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        for mode in ('decision','dashboard'):
            child = {**ENV,'N2SF_PAID_KEY_REF':key_ref} if key_ref and mode=='decision' else ENV
            children.append(subprocess.Popen([str(PY),engine,mode],env=child,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        for _ in range(100):
            if any(p.poll() is not None for p in children): raise RuntimeError('engine_start_failed')
            try:
                if health()['status']=='ready' and port_open(CONFIG['dashboard_port']): break
            except Exception: pass
            time.sleep(.3)
        else: raise RuntimeError('engine_start_timeout')
        # No flow archive, no console request logging, TLS validation stays enabled.
        args=[str(MITM),'-q','--mode','regular','--listen-host','127.0.0.1','--listen-port',str(BACKEND_PORT),'-s',str(ROOT/'browser-mode/proxy_addon.py')]
        opts={'confdir':str(CA),'connection_strategy':'lazy','rawtcp':'false','http3':'false','websocket':'false','ssl_insecure':'false','upstream_cert':'false','block_private':'true','flow_detail':'0','body_size_limit':'8m','allow_hosts':r'^chatgpt\.com(?::443)?$'}
        for k,v in opts.items(): args += ['--set',f'{k}={v}']
        children.append(subprocess.Popen(args,env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        for _ in range(100):
            if any(p.poll() is not None for p in children): raise RuntimeError('proxy_start_failed')
            if all(port_open(port) for port in (CONFIG['proxy_port'], BACKEND_PORT, NATIVE_PORT)): break
            time.sleep(.1)
        else: raise RuntimeError('proxy_start_timeout')
        READY.write_text('{}')
        while all(p.poll() is None for p in children): time.sleep(.5)
        raise RuntimeError('child_exited')
    except Exception as exc:
        (STATE/'last-error').write_text(str(exc)[:300])
        raise
    finally:
        READY.unlink(missing_ok=True)
        UI_TOKEN.unlink(missing_ok=True)
        NATIVE_TOKEN.unlink(missing_ok=True)
        for p in children:
            if p.poll() is None: p.terminate()
        for p in children:
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
        (STATE / LEASE_FILE).unlink(missing_ok=True)


def reset_logs():
    if active():
        raise RuntimeError('시연을 종료한 뒤 다시 실행하세요. 종료 명령은 python3 n2sf.py stop 입니다.')
    tables = {
        'audit': ('responses', 'hold_reviews', 'submissions'),
        'integration': ('paid_releases', 'possible_exposures', 'decisions'),
        'protection': ('incidents', 'pauses'),
    }
    files = {}
    for name in tables:
        path = STATE / (name + '.sqlite3')
        if path.is_symlink():
            raise RuntimeError('unsafe_dashboard_database')
        if path.exists():
            info = path.stat()
            if not path.is_file() or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RuntimeError('unsafe_dashboard_database')
            files[name] = path
    if not files:
        return None

    # Keep all three stores in one transaction, with a disk-backed main database.
    first = next(iter(files))
    with closing(sqlite3.connect(files[first].as_uri() + '?mode=rw', uri=True)) as db, db:
        db.execute('PRAGMA foreign_keys=ON')
        for name, path in files.items():
            if name != first:
                db.execute(f'ATTACH DATABASE ? AS {name}', (path.as_uri() + '?mode=rw',))
        db.execute('BEGIN IMMEDIATE')
        targets = []
        for name in files:
            schema = 'main' if name == first else name
            existing = {r[0] for r in db.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type='table'")}
            for table in tables[name]:
                if table in existing and db.execute(f'SELECT 1 FROM {schema}.{table} LIMIT 1').fetchone():
                    targets.append(f'{schema}.{table}')
        if not targets:
            return None

        backup = Path(tempfile.mkdtemp(prefix=time.strftime('backup_%Y%m%d_%H%M%S_'), dir=STATE))
        for path in files.values():
            # Use a separate reader while the transaction above excludes other writers.
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as src, \
                    closing(sqlite3.connect(backup / path.name)) as dest:
                src.backup(dest)
                if dest.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                    raise RuntimeError('백업 검증에 실패해 기록을 유지했습니다.')
        for target in targets:
            db.execute(f'DELETE FROM {target}')
    return str(backup)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('command', choices=['prepare','start','stop','status','serve','native-config','reset-logs'])
    cmd=parser.parse_args().command
    if cmd=='reset-logs' and not STATE.exists():
        print(json.dumps({'backup':None}))
        return
    setup(state_only=cmd=='reset-logs')
    if cmd=='serve': serve(); return
    with (STATE/'control.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if cmd=='prepare': result=prepare()
        elif cmd=='status': result=status()
        elif cmd=='reset-logs': result={'backup':reset_logs()}
        elif cmd=='native-config':
            if not status()['ready'] or not NATIVE_TOKEN.is_file():
                raise RuntimeError('native_channel_not_ready')
            result={'token':NATIVE_TOKEN.read_text().strip(), 'guard_id':GUARD_ID, 'port':NATIVE_PORT}
        elif cmd=='stop':
            pid=active()
            if pid:
                os.kill(pid,signal.SIGTERM)
                for _ in range(120):
                    if not active(): break
                    time.sleep(.15)
            result=status()
            if result['running']: raise RuntimeError('stop_timeout')
        else:
            if not active():
                READY.unlink(missing_ok=True)
                (STATE/'last-error').unlink(missing_ok=True)
                if any(port_open(port) for port in PORTS): raise RuntimeError('port_in_use')
                proc=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'serve'],env=ENV,start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                for _ in range(30):
                    start=stamp(proc.pid)
                    if start: break
                    time.sleep(.05)
                else: raise RuntimeError('supervisor_start_failed')
                PID.write_text(json.dumps({'pid':proc.pid,'stamp':start}))
            for _ in range(100):
                result=status()
                if result['ready'] or not result['running']: break
                time.sleep(.5)
            if not result['ready'] and (STATE/'last-error').is_file(): result['error']=(STATE/'last-error').read_text()
    print(json.dumps(result))


if __name__=='__main__':
    try: main()
    except Exception as exc:
        print(json.dumps({'error':str(exc)[:300]}))
        sys.exit(1)
