"""Loopback-only synthetic HTTP routing lab. No CA, native host, engine, or OS changes."""
import argparse
from collections import Counter
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import threading
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
ORIGIN, PROXY = 28991, 28992
HOSTS = {'protected': 'n2sf-protected.test', 'general': 'n2sf-general.test'}
PHASES = ('off-start', 'on', 'off-end')


def build_extension(target):
    target.mkdir(parents=True, exist_ok=True)
    for name in ('lab.js', 'popup.html', 'popup.js'):
        shutil.copyfile(ROOT/name, target/name)
    shutil.copyfile(ROOT.parent/'extension/pac.js', target/'pac.js')
    manifest = dict(manifest_version=3, name='N2SF HTTP Lab ONLY', version='0.1.0',
                    permissions=['proxy'], incognito='not_allowed',
                    background={'service_worker':'lab.js'}, action={'default_popup':'popup.html'})
    (target/'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')


class Lab:
    def __init__(self):
        self.run = secrets.token_hex(8)
        self.lock = threading.Lock()
        self.counts = Counter()

    def path(self, phase, kind):
        return f'/probe/{self.run}/{phase}/{kind}'

    def identify(self, path, authority):
        for phase in PHASES:
            for kind, host in HOSTS.items():
                if path == self.path(phase, kind) and authority == f'{host}:{ORIGIN}':
                    return phase, kind
        return None

    def hit(self, channel, key):
        with self.lock:
            self.counts[(channel, *key)] += 1

    def report(self):
        with self.lock:
            return [{'phase':p,'kind':k,'origin':self.counts['origin',p,k],
                     'proxy':self.counts['proxy',p,k], 'expected_proxy':int(p=='on' and k=='protected')}
                    for p in PHASES for k in HOSTS]

    def page(self):
        rows = ''
        for r in self.report():
            p,k = r['phase'],r['kind']
            url=f'http://{HOSTS[k]}:{ORIGIN}{self.path(p,k)}'
            rows += f'<tr><td>{p}</td><td><a target="_blank" rel="noopener" href="{url}">{k}</a></td><td>{r["origin"]}</td><td>{r["proxy"]}</td><td>{r["expected_proxy"]}</td></tr>'
        return ('<!doctype html><meta charset="utf-8"><title>N2SF HTTP Lab</title>'
                '<h2>N2SF HTTP PAC 실험</h2><p>합성 전용 확장에서 OFF → ON → OFF 순으로 설정 후 해당 링크만 각각 한 번 열고 이 페이지를 새로고침하세요. 반복 시 서버 재시작.</p>'
                '<table border="1" cellpadding="8"><tr><th>단계</th><th>주소</th><th>원본</th><th>프록시</th><th>기대 프록시</th></tr>'+rows+'</table><p><a href="/results">JSON 결과</a></p>').encode('utf-8')

    @contextmanager
    def servers(self):
        lab = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def send(self, status, body, content_type='text/plain'):
                self.send_response(status); self.send_header('Content-Type',content_type)
                self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                if self.server.server_port == ORIGIN:
                    if self.headers.get('Host') == f'127.0.0.1:{ORIGIN}':
                        if self.path == '/': return self.send(200,lab.page(),'text/html; charset=utf-8')
                        if self.path == '/results': return self.send(200,json.dumps(lab.report()).encode(),'application/json')
                    key=lab.identify(self.path,self.headers.get('Host'))
                    if not key: return self.send(404,b'not a lab probe')
                    lab.hit('origin',key)
                    return self.send(200,b'origin received')
                try:
                    u=urlsplit(self.path)
                    key=lab.identify(u.path,u.netloc)
                    if u.scheme!='http' or u.query or u.fragment or not key or key[1]!='protected': return self.send(403,b'lab proxy destination denied')
                    lab.hit('proxy',key)
                    conn=HTTPConnection('127.0.0.1',ORIGIN,timeout=5)
                    try:
                        conn.request('GET',u.path,headers={'Host':u.netloc}); response=conn.getresponse(); body=response.read()
                        return self.send(response.status,body)
                    finally: conn.close()
                except (OSError,ValueError): return self.send(502,b'lab proxy error')
        servers=[]
        try:
            for port in (ORIGIN,PROXY):
                server=ThreadingHTTPServer(('127.0.0.1',port),Handler);servers.append(server)
                threading.Thread(target=server.serve_forever,daemon=True).start()
            yield
        finally:
            for s in servers: s.shutdown();s.server_close()


def self_test(lab):
    # Evaluate the same production PAC generator in JS, not in Chromium.
    js = '''const vm=require('node:vm');const {makePAC}=require(process.argv[1]);let out={};for(const mode of ['original','lab']){const ctx={};vm.createContext(ctx);vm.runInContext(mode==='original'?makePAC():makePAC(['n2sf-protected.test'],28992),ctx);out[mode]=['n2sf-protected.test','n2sf-general.test'].map(h=>ctx.FindProxyForURL('http://'+h+':28991/',h));}console.log(JSON.stringify(out));'''
    routes=json.loads(subprocess.check_output(['node','-e',js,str(ROOT.parent/'extension/pac.js')],text=True))
    assert routes['original']==['DIRECT','DIRECT']
    assert routes['lab']==['PROXY 127.0.0.1:28992','DIRECT']
    results = {}
    for mode in ('original','lab'):
        with lab.lock:
            lab.counts.clear()
            lab.run = secrets.token_hex(8)
        for p in PHASES:
            for i,(k,h) in enumerate(HOSTS.items()):
                path=lab.path(p,k); authority=f'{h}:{ORIGIN}'
                proxied=p=='on' and routes[mode][i].startswith('PROXY ')
                conn=HTTPConnection('127.0.0.1',PROXY if proxied else ORIGIN,timeout=5)
                try:
                    conn.request('GET',f'http://{authority}{path}' if proxied else path,headers={'Host':authority})
                    response=conn.getresponse(); assert response.status==200;response.read()
                finally: conn.close()
        rows=lab.report()
        assert all(r['origin']==1 and r['proxy']==(r['expected_proxy'] if mode=='lab' else 0) for r in rows),rows
        results[mode]=rows
    for url in ('http://example.com/',f'http://{HOSTS["general"]}:{ORIGIN}{lab.path("on","general")}'):
        conn=HTTPConnection('127.0.0.1',PROXY,timeout=5)
        conn.request('GET',url);r=conn.getresponse();assert r.status==403;r.read();conn.close()
    assert lab.report()==rows
    print(json.dumps({'test':'Node PAC + Python HTTP (NOT Chrome)','routes':routes,'before':results['original'],'after':results['lab'],'denied_out_of_scope':2},indent=2))


def main():
    p=argparse.ArgumentParser();p.add_argument('--self-test',action='store_true');p.add_argument('--build-extension',type=Path);args=p.parse_args()
    if args.build_extension:
        build_extension(args.build_extension);print(args.build_extension.resolve());return
    lab=Lab()
    with lab.servers():
        if args.self_test: return self_test(lab)
        print(f'Lab: http://127.0.0.1:{ORIGIN}/ ; proxy: 127.0.0.1:{PROXY}',flush=True)
        print('Press Ctrl+C to stop. Turn extension OFF first.',flush=True)
        try: threading.Event().wait()
        except KeyboardInterrupt: pass

if __name__=='__main__': main()
