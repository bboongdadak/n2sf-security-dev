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


@pytest.mark.parametrize('body,expected', [(b'',None),(b'example','unexpected_read_body')])
def test_existing_chat_is_a_read_not_a_grant(addon,body,expected):
    f=flow()
    f.request.method='GET'
    f.request.path='/backend-api/conversation/12345678-1234-1234-1234-123456789012'
    f.request.raw_content=body
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    if expected is None:
        assert f.response is None
        assert not (addon.state/'proxy-events.jsonl').exists()
    else:
        assert f.response.status_code == 403
        assert json.loads(f.response.content)['reason_code'] == expected
    assert not f.metadata


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path', [
    '/', '/api/auth/session', '/backend-api/me?timezone_offset_min=-540',
    '/backend-api/accounts/check/v4-2023-04-27',
    '/backend-api/conversations?offset=0&limit=28&order=updated',
    '/backend-api/conversation/12345678-1234-1234-1234-123456789012',
    '/backend-api/models', '/assets/app.js',
    '/backend-api/models?iim=false&include_icons=false&is_gizmo=true',
    '/cdn/assets/startup-v2/optimized/assets/123.0123456789.js?__codex_import_retry=1234567890123-1',
    '/cdn/assets/startup-v2/optimized/assets/async/123.0123456789.js',
])
def test_screen_reads_skip_decisions_and_grants(addon,method,path):
    async def unexpected(*args):
        pytest.fail('A screen read must not request a decision or a prompt grant')
    addon.evaluate=addon.pilot_release=unexpected
    f=flow()
    f.request.method=method
    f.request.path=path
    f.request.raw_content=b''
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    assert f.response is None
    assert not f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()


@pytest.mark.parametrize('method,path,body,reason', [
    ('GET','/backend-api/models?query=private-example',b'','unsupported_route'),
    ('GET','/backend-api/models?is_gizmo=true&query=private-example',b'','unsupported_route'),
    ('GET','/backend-api/models?is_gizmo=true',b'private-example','unexpected_read_body'),
    ('GET','/unknown',b'','unsupported_route'),
    ('HEAD','/backend-api/models',b'private-example','unexpected_read_body'),
    ('GET','/backend-api/conversations',b'private-example','unexpected_read_body'),
    ('POST','/backend-api/models',b'private-example','unsupported_route'),
    ('POST','/unclassified',b'private-example','unsupported_route'),
])
def test_non_screen_input_is_held_without_analysis(addon,method,path,body,reason):
    async def unexpected(*args):
        pytest.fail('Unrecognized input must not be sent for prompt analysis')
    addon.evaluate=addon.pilot_release=unexpected
    f=flow()
    f.request.method=method
    f.request.path=path
    f.request.raw_content=body
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    assert f.response.status_code==403
    log=(addon.state/'proxy-events.jsonl').read_text()
    event=json.loads(log)
    assert (event['action'],event['reason_code'],event['outcome'])==('HOLD',reason,'NOT_FORWARDED')
    assert 'private-example' not in log


def test_refused_web_read_has_no_url_or_body_in_log(addon):
    f=flow()
    f.request.method='GET'
    f.request.path='/backend-api/conversations?query=private-example'
    f.request.raw_content=b''
    addon.requestheaders(f)
    log=(addon.state/'proxy-events.jsonl').read_text()
    event=json.loads(log)
    assert f.response.status_code == 403 and event['outcome']=='NOT_FORWARDED'
    assert event['stage']=='read' and event['local_status']==403
    assert event['reason_code']=='unsupported_route'
    assert 'status' not in event and 'private-example' not in log and '/backend-api' not in log


@pytest.mark.parametrize('body',[b'',b'private-body'])
def test_diagnostic_account_reads(addon,body):
    addon.route_logging=True
    f=flow()
    f.request.method='GET'
    f.request.path='/backend-api/accounts/check/v4-2023-04-27?timezone_offset_min=-540'
    f.request.raw_content=body
    f.request.headers['Cookie']='private-cookie'
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    if body:
        assert f.response.status_code==403
    else:
        assert f.response is None
        f.response=SimpleNamespace(headers={},status_code=403)
    addon.responseheaders(f)
    addon.response(f)
    log=(addon.state/'route-diagnostics.jsonl').read_text()
    event=json.loads(log)
    assert event['category']=='account' and event['status']==403 and event['method']=='GET'
    assert event['outcome']==('NOT_FORWARDED' if body else 'UPSTREAM_RESPONDED')
    assert event['reason_code']==('unexpected_read_body' if body else None)
    assert event['query_fields']==['timezone_offset_min']
    assert not any(v in log for v in ('private','2023-04-27','-540'))
    assert not f.metadata


def test_model_list_diagnostics_keep_only_known_option_names(addon):
    addon.route_logging=True
    for suffix in ('', '&private_key=private_value'):
        f=flow()
        f.request.method='GET'
        f.request.path='/backend-api/models?iim=true&include_icons=false&is_gizmo=false'+suffix
        f.request.raw_content=b''
        addon.requestheaders(f)
        asyncio.run(addon.request(f))
        if suffix:
            assert f.response.status_code==403
        else:
            assert f.response is None
            f.response=SimpleNamespace(status_code=200)
        addon.response(f)
    log=(addon.state/'route-diagnostics.jsonl').read_text()
    allowed,held=map(json.loads,log.splitlines())
    assert allowed['query_fields']==['iim','include_icons','is_gizmo']
    assert (allowed['policy'],allowed['outcome'])==('read','UPSTREAM_RESPONDED')
    assert held['query_fields'][-1]=='<other>'
    assert (held['policy'],held['outcome'])==('deny','NOT_FORWARDED')
    assert not any(value in log for value in ('private_key','private_value','=true','=false','"true"','"false"'))


def test_diagnostic_paths_and_query_are_redacted(addon):
    addon.route_logging=True
    for path in ('/backend-api/accounts/check?SecretKey=my-value','/backend-api/HiddenUser/secret',
                 '/c/12345678-1234-1234-1234-123456789012?message=private'):
        f=flow()
        f.request.path=path
        f.request.method='GET'
        f.request.raw_content=b''
        addon.requestheaders(f)
        assert f.response.status_code==403
        addon.response(f)
    log=(addon.state/'route-diagnostics.jsonl').read_text()
    rows=list(map(json.loads,log.splitlines()))
    assert len(rows)==3
    assert rows[0]['path_only_policy']=='read' and rows[0]['policy']=='deny'
    assert not any(part in log for part in ('SecretKey','my-value','HiddenUser','secret','12345678','private'))


def test_diagnostic_read_upstream_error_without_request_content(addon):
    addon.route_logging=True
    f=flow()
    f.request.method='HEAD'
    f.request.path='/backend-api/me'
    f.request.raw_content=b''
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    addon.error(f)
    event=json.loads((addon.state/'route-diagnostics.jsonl').read_text())
    assert event['category']=='profile' and event['outcome']=='UPSTREAM_UNCONFIRMED'
    assert event['status'] is None
    assert not (addon.state/'proxy-events.jsonl').exists()


def test_route_logging_is_off_by_default(addon):
    f=flow()
    f.request.path='/unknown'
    addon.requestheaders(f)
    assert f.response.status_code==403
    assert not (addon.state/'route-diagnostics.jsonl').exists()


def test_route_flag_preserves_prompt_review_without_schema_logging(addon,monkeypatch):
    monkeypatch.setenv('N2SF_ROUTE_DIAGNOSTICS','1')
    proxy=type(addon)()
    checked=[]
    async def evaluate(req):
        checked.append(req.prompt)
        return DecisionResponse(action='HOLD',reason_code='analysis_incomplete')
    proxy.evaluate=evaluate
    f=flow()
    proxy.requestheaders(f)
    asyncio.run(proxy.request(f))
    proxy.response(f)
    assert checked==['가상 문장입니다.']
    assert f.response.status_code==403
    data=(proxy.state/'route-diagnostics.jsonl').read_text()
    start,event=map(json.loads,data.splitlines())
    assert start['outcome']=='STARTED'
    assert event['policy']=='inspect' and event['category']=='conversation'
    assert event['reason_code']=='analysis_incomplete'
    assert not (proxy.state/'conversation-schema.jsonl').exists()
    assert checked[0] not in json.dumps(event,ensure_ascii=False)
