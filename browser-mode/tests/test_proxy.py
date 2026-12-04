"""Hook-level tests with a fake mitmproxy HTTP surface, not live network tests."""
import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
import pytest
BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
sys.path.insert(0,str(BASE.parent/'stack/proxy/src'))
from contracts import DecisionResponse
from test_provider import fixture,raw

@pytest.fixture
def addon(monkeypatch,tmp_path):
    (tmp_path/'engine.token').write_text('secret')
    monkeypatch.setenv('N2SF_BROWSER_STATE',str(tmp_path))
    mod=ModuleType('mitmproxy')
    mod.http=SimpleNamespace(Response=SimpleNamespace(make=lambda status,body,headers:SimpleNamespace(status_code=status,content=body,headers=headers)))
    monkeypatch.setitem(sys.modules,'mitmproxy',mod)
    spec=importlib.util.spec_from_file_location('browser_test_addon',BASE/'proxy_addon.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m.BrowserProxy()


class Req:
    host='chatgpt.com';port=443;scheme='https';path='/backend-api/conversation';method='POST';stream=True
    def __init__(self):self.headers={'content-type':'application/json'};self.raw_content=raw(fixture())
    @property
    def content(self):return self.raw_content
    @content.setter
    def content(self,v):self.raw_content=v


def flow():return SimpleNamespace(request=Req(),response=None,metadata={})


@pytest.mark.parametrize('action',['ALLOW','MASK','BLOCK','HOLD'])
def test_verdict(addon,action):
    f=flow(); before=f.request.raw_content
    async def evaluate(req):
        assert req.destination=='https://chatgpt.com' and req.prompt=='가상 문장입니다.'
        return DecisionResponse(action=action,reason_code='test',masked_prompt='안내' if action=='MASK' else None)
    addon.evaluate=evaluate
    addon.requestheaders(f);assert f.request.stream is False
    asyncio.run(addon.request(f))
    if action in ('BLOCK','HOLD'):assert f.response.status_code==403 and f.request.raw_content==before
    elif action=='ALLOW':assert f.response is None and f.request.raw_content==before
    else:assert f.response is None and json.loads(f.request.raw_content)['messages'][0]['content']['parts']==['안내']
    assert '가상 문장' not in (addon.state/'proxy-events.jsonl').read_text()


@pytest.mark.parametrize('host,port,scheme,path,method',[('github.com',443,'https','/','GET'),('chatgpt.com.evil',443,'https','/','GET'),('chatgpt.com',444,'https','/','GET'),('chatgpt.com',443,'http','/','GET'),('chatgpt.com',443,'https','/unknown','POST')])
def test_denied(addon,host,port,scheme,path,method):
    f=flow(); f.request.host=host;f.request.port=port;f.request.scheme=scheme;f.request.path=path;f.request.method=method
    addon.requestheaders(f);assert f.response.status_code==403


def test_failure_closed(addon):
    f=flow()
    async def evaluate(_):raise TimeoutError()
    addon.evaluate=evaluate
    asyncio.run(addon.request(f));assert f.response.status_code==503


def test_audit_failure(addon):
    f=flow()
    async def evaluate(_):return DecisionResponse(action='ALLOW',reason_code='test')
    addon.evaluate=evaluate;addon.record=lambda **_:False
    asyncio.run(addon.request(f));assert f.response.status_code==503


def test_connect_and_upstream_denied(addon):
    f=flow();f.request.host='example.com';addon.http_connect(f);assert f.response.status_code==403
    data=SimpleNamespace(server=SimpleNamespace(address=('example.com',443),error=None));addon.server_connect(data);assert data.server.error


def test_stream_response(addon):
    f=flow(); f.response=SimpleNamespace(headers={'content-type':'text/event-stream'},stream=False);addon.responseheaders(f);assert f.response.stream
