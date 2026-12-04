import asyncio
from pathlib import Path
from types import SimpleNamespace
import sys
import httpx
import pytest
from fastapi import FastAPI
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_preflight import install_ui_preflight

TOKEN='a'*64
HEADERS={'Origin':'chrome-extension://'+'a'*32,'X-N2SF-UI-Token':TOKEN}

@pytest.mark.parametrize('action',['BLOCK','HOLD','ALLOW','MASK'])
def test_preflight_never_releases(action):
    async def run():
        app=FastAPI();calls=[]
        async def decide(req):
            calls.append(req)
            await asyncio.sleep(.01)
            return SimpleNamespace(action=action,reason_code='test_reason',masked_prompt='masked')
        app.state.browser_analysis=SimpleNamespace(decide=decide)
        install_ui_preflight(app,TOKEN)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1:28882') as c:
            for headers in ({},{'Origin':'https://chatgpt.com','X-N2SF-UI-Token':TOKEN},{'Origin':HEADERS['Origin'],'X-N2SF-UI-Token':'wrong'},{'Origin':HEADERS['Origin'],'X-N2SF-Proxy-Token':TOKEN}):
                assert (await c.post('/ui-preflight',json={'prompt':'synthetic'},headers=headers)).status_code==401
            assert not calls
            for payload in ({'prompt':'','extra':1},{'prompt':'x'*8193},{'prompt':[]},{'prompt':'x','destination':'external'}):
                assert (await c.post('/ui-preflight',json=payload,headers=HEADERS)).status_code==400
            r=await c.post('/ui-preflight',json={'prompt':'synthetic'},headers=HEADERS)
            assert r.status_code==202; job=r.json()['job_id']
            assert (await c.post('/ui-preflight',json={'prompt':'another'},headers=HEADERS)).status_code==429
            await asyncio.sleep(.03)
            r=await c.post('/ui-preflight',json={'job_id':job},headers=HEADERS)
            assert r.json()['action']==action and r.json()['may_submit'] is False
            assert 'masked_prompt' not in r.json() and len(calls)==1 and calls[0].destination=='https://chatgpt.com'
            assert calls[0].request_id.startswith('ui-')
            assert 'synthetic' not in r.text
    asyncio.run(run())
