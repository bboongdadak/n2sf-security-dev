"""Optional actual React rendering in a local page using captured ASGI fixture responses. No live browser service or real model. Run from project root with verify.sh --native-dom."""
import asyncio, os, tempfile, shutil, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from test_track_b_integration import setup, SCHED,MIXED
from integration_dashboard import install_dashboard
from security_engine.storage.admin import AdminStore
from security_engine.api.admin import create_app

root=Path(__file__).resolve().parents[2]; tempdir=tempfile.TemporaryDirectory(); state=Path(tempdir.name); os.chmod(state,0o700)
async def data():
    b,g=setup(state)
    r=await b.evaluate(MIXED,g); assert r.response.action=='MASK';b.release(r)
    c=await b.evaluate(SCHED,g);assert c.response.action=='BLOCK'
    h=await b.evaluate('분석할 수 없는 문장',g);assert h.response.action=='HOLD'
    return r,c,h
r,c,h=asyncio.run(data())
url='sqlite:///'+str(state/'browser.sqlite3');AdminStore(url,create_schema=True).close()
app=create_app(url,'a'*64,dashboard_dir=root/'dashboard/dist');install_dashboard(app,state)
from fastapi.testclient import TestClient
client=TestClient(app)
api={'/api/console/requests':client.get('/api/console/requests').json(),'/health':client.get('/health').json()}
for result in (r,c,h):
    path='/api/console/requests/'+result.request_id
    api[path]=client.get(path).json()
assets=root/'dashboard/dist/assets'
code=(assets/'index-BdaPIyKq.js').read_text().replace('import {browserAudit} from "./browser-audit.js";','',1)
code=(assets/'browser-audit.js').read_text().replace('export function browserAudit','function browserAudit',1)+'\n'+code
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('N2SF_TEST_CHROMIUM') or shutil.which('chromium'),headless=True,args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1440,'height':1000})
    errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
    page.set_content('<div id="root"></div>')
    page.add_style_tag(content=(assets/'index-Cy412Vec.css').read_text())
    page.evaluate("""api => {
      window.fetch=async path=>new Response(JSON.stringify(api[String(path).split('?')[0]]??{}),{headers:{'content-type':'application/json'}});
      window.history.replaceState=()=>{};
    }""",api)
    page.add_script_tag(type='module',content=code)
    page.get_by_role('button',name='관리자로 입장').click(timeout=8000)
    page.locator('[data-request-id="'+c.request_id+'"]').first.click(timeout=8000)
    page.get_by_text('Browser Mode · 실제 전송 기록',exact=True).wait_for(timeout=8000)
    page.get_by_text('제한 결합 탐지',exact=True).first.wait_for()
    page.get_by_role('tab',name='분석 결과').click()
    page.get_by_text('정보 결합 근거 · 잠재 노출 이력').wait_for()
    assert 'operating_schedule' in page.locator('dialog').inner_text()
    assert not errors,errors
    print('PASS original React UI fixture: combination BLOCK detail, redacted evidence, related history')
    page.get_by_role('button',name='목록',exact=True).click()
    page.locator('[data-request-id="'+r.request_id+'"]').first.click(timeout=8000)
    page.get_by_text('Browser Mode · 실제 전송 기록',exact=True).wait_for(timeout=8000)
    page.get_by_role('tab',name='분석 결과').click()
    page.get_by_text('독립 제한 구절 제거 · 재검증',exact=True).wait_for()
    page.get_by_text('대체 본문 승인',exact=True).wait_for()
    assert '192.0.2.99' not in page.locator('dialog').inner_text()
    assert not errors,errors
    print('PASS original React UI fixture: MASK approved body and withheld original; no browser errors')
    browser.close()

tempdir.cleanup()
