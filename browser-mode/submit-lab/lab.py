#!/usr/bin/env python3
"""Local-only Track A submit/release lab. No upstream network calls, CA or proxy changes."""
import argparse
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from collections import Counter
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

HOST = '127.0.0.1'
PORT = 28993
ALLOW = '가상 박람회 안내 책자입니다.'
MASK = '공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.'
MASKED = '공지. 솔잎장치의 IP 주소는 [MASKED]이다. 일반 안내.'
BLOCK = '별빛연구원의 내부 시스템 IP 주소는 192.0.2.44입니다.'
HOLD = '우리는 매주 금요일에 자체휴강 합니다.'

class State:
    def __init__(self):
        self.token = secrets.token_hex(32)
        self.grants = {}
        self.lock = threading.Lock()
        self.counts = Counter()
        self.received = []
    def inspect(self, prompt):
        action, output = {ALLOW: ('ALLOW', ALLOW), MASK: ('MASK', MASKED), BLOCK: ('BLOCK', None), HOLD: ('HOLD', None)}.get(prompt, ('HOLD', None))
        r = {'state':'done','action':action,'reason_code':'mock_'+action.lower(),'may_submit':False}
        with self.lock:
            self.counts['decision_'+action] += 1
            now = time.monotonic()
            self.grants = {k:v for k,v in self.grants.items() if v[1] > now}
            if output is not None and len(self.grants)<128:
                ticket = secrets.token_hex(32)
                self.grants[ticket] = (output, now+30)
                r.update(may_submit=True, approved_prompt=output, ticket=ticket)
        return r
    def receive(self, ticket, prompt):
        with self.lock:
            # Consume even on mismatch. Approval is bound to exact replacement text and local endpoint.
            grant = self.grants.pop(ticket, None)
            if not grant or grant[1] <= time.monotonic() or not secrets.compare_digest(grant[0].encode(),prompt.encode()):
                self.counts['receiver_denied'] += 1
                return False
            self.received.append(prompt)
            self.counts['receiver_accepted'] += 1
            return True

PAGE = '''<!doctype html><html lang="ko"><meta charset="utf-8"><title>Track A | Local Submit Lab</title><style>body{font:16px system-ui;max-width:720px;margin:8vh auto;padding:24px;color:#222}h1{font-size:24px}form{border:1px solid #bbb;border-radius:16px;padding:16px} [contenteditable]{min-height:85px;outline:0;white-space:pre-wrap}button{padding:8px 16px;cursor:pointer}pre{white-space:pre-wrap;background:#f4f4f4;padding:16px}small{color:#555}</style><h1>Track A · 로컬 전송 테스트</h1><p>Mock Engine / 합성 데이터 전용. 실제 ChatGPT에 연결하지 않습니다.</p><form id="lab-form"><div role="textbox" contenteditable="true" aria-label="ChatGPT에게 물어보세요"></div><button type="submit" aria-label="보내기">보내기</button></form><h2>로컬 응답</h2><pre id="result">아직 수신 없음</pre><p><a href="/results" target="_blank">수신 결과 JSON</a></p><script src="/fixture.js"></script></html>'''
FIXTURE = '''const form=document.querySelector('#lab-form');
const ed=form.querySelector('[role="textbox"]');
form.addEventListener('submit', async e=>{
 e.preventDefault();
 const ticket=form.dataset.labTicket || ''; delete form.dataset.labTicket;
 const prompt=ed.innerText;
 try { const r=await fetch('/receiver',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket,prompt})});
 if(!r.ok){document.querySelector('#result').textContent='수신기 차단 ('+r.status+')';return;}
 const reader=r.body.getReader();const decoder=new TextDecoder();let text='';
 for(;;){const {done,value}=await reader.read();if(done)break;text+=decoder.decode(value,{stream:true});document.querySelector('#result').textContent=text;}
 text+=decoder.decode();document.querySelector('#result').textContent=text;ed.textContent='';
 } catch {document.querySelector('#result').textContent='로컬 수신 오류';}
});'''

def server(state, port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,status,body,kind='application/json; charset=utf-8'):
            if isinstance(body,dict): body=json.dumps(body,ensure_ascii=False).encode()
            if isinstance(body,str): body=body.encode()
            self.send_response(status);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body)
        def do_GET(self):
            if self.headers.get('Host')!=f'{HOST}:{self.server.server_port}': return self.send(403,{'error':'host'})
            if self.path=='/': self.send(200,PAGE,'text/html; charset=utf-8')
            elif self.path=='/fixture.js': self.send(200,FIXTURE,'application/javascript; charset=utf-8')
            elif self.path=='/results':
                with state.lock: self.send(200,{'mode':'local_mock_only','counts':dict(state.counts),'received':list(state.received)})
            else: self.send(404,{'error':'not_found'})
        def do_POST(self):
            if self.headers.get('Host')!=f'{HOST}:{self.server.server_port}': return self.send(403,{'error':'host'})
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=32768 or self.headers.get('Content-Type')!='application/json': raise ValueError()
                def unique(pairs):
                    d={}
                    for k,v in pairs:
                        if k in d: raise ValueError()
                        d[k]=v
                    return d
                data=json.loads(self.rfile.read(length),object_pairs_hook=unique)
                if type(data) is not dict or type(data.get('prompt')) is not str or len(data['prompt'])>8192: raise ValueError()
                data['prompt'].encode('utf-8')
            except (ValueError,UnicodeError,RecursionError): return self.send(400,{'error':'bad_body'})
            if self.path=='/inspect':
                if not secrets.compare_digest(self.headers.get('X-Lab-Token',''),state.token): return self.send(401,{'error':'unauthorized'})
                if set(data)!={'prompt'}: return self.send(400,{'error':'bad_fields'})
                return self.send(200,state.inspect(data['prompt']))
            if self.path=='/receiver':
                if set(data)!={'prompt','ticket'} or type(data['ticket']) is not str: return self.send(400,{'error':'bad_fields'})
                if not state.receive(data['ticket'],data['prompt']): return self.send(403,{'error':'unapproved'})
                # A genuine local streamed response; no external provider.
                self.send_response(200);self.send_header('Content-Type','text/plain; charset=utf-8');self.send_header('Cache-Control','no-store');self.end_headers()
                for chunk in ('로컬 수신 확인\n',data['prompt']):
                    self.wfile.write(chunk.encode());self.wfile.flush();time.sleep(.1)
                return
            self.send(404,{'error':'not_found'})
    return ThreadingHTTPServer((HOST,port),Handler)

RELEASE = '''      if(r.state==='done' && r.may_submit===true && ['ALLOW','MASK'].includes(r.action)) {
        // LOCAL MOCK ONLY: the production ChatGPT guard is never modified.
        if(location.origin!==LAB_ORIGIN || mode!=='ON' || (await call('guard-state')).mode!=='ON' || mode!=='ON')throw Error('lab_context_changed');
        const current=editor();
        if(current!==ed || ed.innerText!==prompt || !ed.isConnected)throw Error('draft_changed');
        const approved=r.approved_prompt;
        if(typeof approved!=='string'||!approved.trim()||approved.length>8192||!/^[a-f0-9]{64}$/.test(r.ticket))throw Error('invalid_approval');
        if((r.action==='ALLOW'&&approved!==prompt)||(r.action==='MASK'&&approved===prompt))throw Error('bad_mask');
        const form=ed.closest('form#lab-form');
        const button=form?.querySelector(SEND);
        if(!form||!button||button.disabled)throw Error('lab_form_missing');
        if(r.action==='MASK'){ed.textContent=approved;ed.dispatchEvent(new Event('input',{bubbles:true}));}
        if(editor()!==ed||ed.innerText!==approved)throw Error('replacement_mismatch');
        permit={form,button,text:approved};form.dataset.labTicket=r.ticket;
        try {form.requestSubmit(button);} finally {permit=null;delete form.dataset.labTicket;}
        banner(r.action,'합성 로컬 수신기로 제출했습니다. 수신 결과를 확인하세요.');return;
      }
'''

def build_extension(destination, state, port):
    # Read user-tested 0.3.2 guard and change only a generated lab copy.
    root=Path(__file__).resolve().parents[1]
    source=(root/'session-extension/guard.js').read_text(encoding='utf-8')
    def replace(old,new):
        nonlocal source
        if source.count(old)!=1: raise RuntimeError('Unsupported guard revision: '+old[:90])
        source=source.replace(old,new,1)
    if 'aria-label="보내기"' not in source or 'aria-label="ChatGPT에게 물어보세요"' not in source: raise RuntimeError('Expected tested DOM selectors')
    origin=f'http://{HOST}:{port}'
    replace("  let mode = 'UNKNOWN', busy = false;", "  const LAB_ORIGIN = "+json.dumps(origin)+";\n  if(location.origin!==LAB_ORIGIN)return;\n  let permit=null;\n  let mode = 'UNKNOWN', busy = false;")
    replace("      if(r.state!=='done'||r.may_submit!==false)throw Error('invalid_result');", RELEASE+"      if(r.state!=='done'||r.may_submit!==false)throw Error('invalid_result');")
    replace('  function gate(e) {', '''  function gate(e) {
    if(permit && e.type==='submit' && e.target===permit.form && e.submitter===permit.button && editor()?.innerText===permit.text && mode==='ON') {permit=null;return;}''')
    # Local lab always guards. It has no production proxy permissions.
    source=source.replace('ChatGPT로 제출하지 않았습니다.','로컬 수신기로 제출하지 않았습니다.').replace('ChatGPT 제출을 중단했습니다.','로컬 제출을 중단했습니다.')
    m={'manifest_version':3,'name':'N2SF Local Submit Lab ONLY','version':'0.1.0','description':'Local mock only, no ChatGPT permission.','host_permissions':[origin+'/*'],'background':{'service_worker':'background.js'},'content_scripts':[{'matches':[origin+'/*'],'js':['guard.js'],'run_at':'document_start','all_frames':False}]}
    bg='''const ORIGIN=%s, TOKEN=%s;
chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
 if(sender.id!==chrome.runtime.id||sender.frameId!==0||!sender.tab||new URL(sender.url).origin!==ORIGIN)return false;
 if(msg.command==='guard-state'){reply({mode:'ON'});return false;}
 if(msg.command!=='guard-start'||typeof msg.prompt!=='string')return false;
 fetch(ORIGIN+'/inspect',{method:'POST',headers:{'Content-Type':'application/json','X-Lab-Token':TOKEN},body:JSON.stringify({prompt:msg.prompt}),credentials:'omit',redirect:'error',signal:AbortSignal.timeout(8000)}).then(r=>{if(!r.ok)throw Error();return r.json()}).then(reply).catch(()=>reply({error:'lab_unavailable'}));return true;
});'''%(json.dumps(origin),json.dumps(state.token))
    if destination.is_symlink(): raise RuntimeError('Symlink destination refused')
    if destination.exists() and any(destination.iterdir()):
        existing=destination/'manifest.json'
        if not existing.is_file() or json.loads(existing.read_text(encoding='utf-8')).get('name')!='N2SF Local Submit Lab ONLY':
            raise RuntimeError('Choose an empty folder or an existing local lab extension folder')
    destination.mkdir(parents=True,exist_ok=True)
    for name in ('manifest.json','guard.js','background.js'):
        if (destination/name).is_symlink(): raise RuntimeError('Symlink file refused')
    for name,content in {'manifest.json':json.dumps(m,indent=2),'guard.js':source,'background.js':bg}.items():
        (destination/name).write_text(content,encoding='utf-8')
    return destination

def self_test():
    state=State();s=server(state,0);threading.Thread(target=s.serve_forever,daemon=True).start()
    base=f'http://{HOST}:{s.server_port}';opener=build_opener(ProxyHandler({}));checks=0
    def post(path,data,auth=True):
        h={'Content-Type':'application/json'}
        if auth:h['X-Lab-Token']=state.token
        try:
            with opener.open(Request(base+path,data=json.dumps(data).encode(),headers=h),timeout=5) as r:return r.status,r.read().decode()
        except HTTPError as e:return e.code,e.read().decode()
    def check(cond):
        nonlocal checks
        assert cond;checks+=1
    try:
        check(post('/inspect',{'prompt':ALLOW},False)[0]==401)
        for prompt,act,out in [(ALLOW,'ALLOW',ALLOW),(MASK,'MASK',MASKED),(BLOCK,'BLOCK',None),(HOLD,'HOLD',None),('unknown','HOLD',None)]:
            status,body=post('/inspect',{'prompt':prompt});r=json.loads(body)
            check(status==200 and r['action']==act and r['may_submit']==(out is not None))
            if out is not None:
                check(r['approved_prompt']==out)
                status,body=post('/receiver',{'ticket':r['ticket'],'prompt':out},False)
                check(status==200 and body=='로컬 수신 확인\n'+out)
                check(post('/receiver',{'ticket':r['ticket'],'prompt':out},False)[0]==403)
            else:check('ticket' not in r and 'approved_prompt' not in r)
        r=json.loads(post('/inspect',{'prompt':MASK})[1]);check(post('/receiver',{'ticket':r['ticket'],'prompt':MASK},False)[0]==403)
        check(post('/receiver',{'ticket':r['ticket'],'prompt':MASKED},False)[0]==403)
        r=json.loads(post('/inspect',{'prompt':ALLOW})[1]);state.grants[r['ticket']]=(ALLOW,time.monotonic()-1)
        check(post('/receiver',{'ticket':r['ticket'],'prompt':ALLOW},False)[0]==403)
        check(post('/receiver',{'ticket':'fake','prompt':ALLOW},False)[0]==403)
        check(state.received==[ALLOW,MASKED])
        print(f'[PASS] {checks} HTTP checks; only ALLOW and masked text reached local receiver')
    finally:s.shutdown();s.server_close()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--self-test',action='store_true');p.add_argument('--extension-dir',type=Path);args=p.parse_args()
    if args.self_test: self_test();return
    if args.extension_dir is None:p.error('--extension-dir is required')
    state=State();s=server(state,PORT)
    try:
        print('[OK] Local lab extension:',build_extension(args.extension_dir,state,PORT));print(f'[OK] http://{HOST}:{PORT}/ (local only). Ctrl+C to stop.',flush=True);s.serve_forever()
    except KeyboardInterrupt: pass
    finally:s.server_close()
if __name__=='__main__':main()
