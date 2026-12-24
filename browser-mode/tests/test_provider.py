import copy
from itertools import permutations, product
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider import parse_submission, route


def fixture():
    return {'action':'next','messages':[{'id':'12345678-1234-1234-1234-123456789012','author':{'role':'user'},'content':{'content_type':'text','parts':['가상 문장입니다.']}}], 'model':'auto'}


def raw(p): return json.dumps(p,ensure_ascii=False).encode()


def test_korean_and_mask():
    p=fixture(); s=parse_submission(raw(p)); assert s.prompt=='가상 문장입니다.'
    replacement=json.loads(s.replacement('안내 문장입니다.'))
    p['messages'][0]['content']['parts'][0]='안내 문장입니다.'
    assert replacement==p


@pytest.mark.parametrize('mutation',[
    lambda p:p.update(extra='secret'),
    lambda p:p['messages'].append(copy.deepcopy(p['messages'][0])),
    lambda p:p['messages'][0].update(metadata={'secret':'x'}),
    lambda p:p['messages'][0]['content']['parts'].append('unseen'),
    lambda p:p['messages'][0]['content'].update(content_type='image'),
    lambda p:p['messages'][0]['content']['parts'].__setitem__(0,' '),
    lambda p:p['messages'][0]['content']['parts'].__setitem__(0,'x'*8193),
    lambda p:p.update(model='arbitrary string'),
    lambda p:p.update(conversation_id='secret'),
])
def test_reject_unknown_content(mutation):
    p=fixture();mutation(p)
    with pytest.raises(ValueError):parse_submission(raw(p))


@pytest.mark.parametrize('data',[b'{"action":"next","action":"next"}',b'{"bad":NaN}',b'null',b'\xff',b'x'*65537])
def test_reject_invalid(data):
    with pytest.raises(ValueError):parse_submission(data)


@pytest.mark.parametrize('method,path,expected', [('POST','/backend-api/conversation','inspect'),('POST','/backend-api/conversation?x=1','deny'),('POST','/upload','file'),('GET','/','read'),('GET','/?secret=1','deny'),('GET','/assets/a.js','read'),('GET','/assets/../b','deny'),('GET','/unknown','deny'),('PUT','/','deny')])
def test_routes(method,path,expected): assert route(method,path)==expected


CHAT = '12345678-1234-1234-1234-123456789012'


@pytest.mark.parametrize('path', [
    f'/c/{CHAT}', f'/c/{CHAT}/', f'/backend-api/conversation/{CHAT}',
    '/backend-api/conversations?limit=10',
    '/backend-api/conversations?offset=0&limit=28&order=updated&is_archived=false&is_starred=false',
])
def test_history_reads_only(path):
    assert route('GET',path) == 'read'
    assert route('HEAD',path) == 'read'
    for method in ('POST','PATCH','DELETE','PUT'):
        assert route(method,path) == 'deny'


@pytest.mark.parametrize('path', [
    '/c/unknown', f'/c/{CHAT}/more', f'/c/{CHAT}?text=demo',
    '/backend-api/conversation/not-a-chat', f'/backend-api/conversation/{CHAT}/messages',
    '/backend-api/conversations?query=example', '/backend-api/conversations?offset=-1',
    '/backend-api/conversations?limit=10&limit=20', '/backend-api/conversations?limit=0',
    '/backend-api/conversations?limit=101', '/backend-api/conversations?order=other',
    '/backend-api/conversations?limit=1&', '/backend-api/conversations?is_archived=other',
    '/backend-api/conversations?limit=2%30', '/backend-api/conversations?offset=0&query=demo',
])
def test_unrecognized_history_requests_remain_held(path):
    assert route('GET',path) == 'deny'


@pytest.mark.parametrize('base', [
    '/backend-api/me', '/backend-api/accounts/check', '/backend-api/accounts/check/v4-2023-04-27',
])
def test_account_reads_are_not_message_routes(base):
    for suffix in ('', '?timezone_offset_min=-540', '?timezone_offset_min=840'):
        for method in ('GET','HEAD'):
            assert route(method,base+suffix)=='read'
        for method in ('POST','PUT','PATCH','DELETE'):
            assert route(method,base+suffix)=='deny'
    for suffix in ('?', '?message=sample','?timezone_offset_min=850','?timezone_offset_min=-900',
                   '?timezone_offset_min=10&message=test','?timezone_offset_min=1&timezone_offset_min=2',
                   '?timezone_offset_min=%31','/messages','/../profile'):
        assert route('GET',base+suffix)=='deny'


def test_query_on_submission_is_not_a_screen_read():
    for path in ('/backend-api/conversation','/backend-api/f/conversation'):
        assert route('POST',path)=='inspect'
        assert route('POST',path+'?timezone_offset_min=-540')=='deny'
        assert route('GET',path+'?timezone_offset_min=-540')=='deny'


@pytest.mark.parametrize('path', [
    '/cdn/assets/startup-v2/optimized/assets/123.0123456789.js?__codex_import_retry=1234567890123-1',
    '/cdn/assets/startup-v2/optimized/assets/async/0123456789ab.css?__codex_import_retry=1234567890123-2',
    '/cdn/assets/startup-v2/optimized/assets/icon.0a1b2c3d.svg',
    '/cdn/assets/startup-v2/optimized/assets/10ef20ac30bd.png',
    '/cdn/assets/startup-v2/optimized/assets/brand-logo-deadbeef.webp',
    '/_next/static/chunks/app.123.js', '/assets/fonts/demo.woff2',
])
def test_screen_files_are_read_only(path):
    assert route('GET', path) == route('HEAD', path) == 'read'
    assert route('POST', path) == 'deny'
    assert route('GET', path + ('&' if '?' in path else '?') + 'query=sample') == 'deny'


@pytest.mark.parametrize('path', [
    '/cdn/assets/startup-v2/optimized/assets/123.0123456789.js?__codex_import_retry=unknown',
    '/cdn/assets/startup-v2/optimized/assets/logo.svg',
    '/cdn/assets/startup-v2/optimized/assets/private/abcdef12.png',
    '/cdn/assets/startup-v2/optimized/assets/abcdef12.txt',
    '/cdn/assets/startup-v2/optimized/assets/abcdef12.webp?search=sample',
    '/assets/unknown', '/_next/static//a.js', '/assets/../test.css',
    '/assets/image.png?text=sample', '/assets/private.txt', '/assets/invalid%2Fpath.js',
    '/backend-api/accounts/unknown', '/backend-api/conversation', '/backend-api/f/conversation/prepare',
])
def test_unknown_screen_requests_stay_held(path):
    assert route('GET', path) == route('HEAD', path) == 'deny'


@pytest.mark.parametrize('options', [
    'iim=false',
    'include_icons=false&is_gizmo=true&iim=true',
])
def test_model_list_accepts_only_read_methods(options):
    path = '/backend-api/models?' + options
    assert route('GET', path) == route('HEAD', path) == 'read'
    for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        assert route(method, path) == 'deny'
    for base in ('/', '/backend-api/me', '/backend-api/conversations', '/backend-api/f/conversation'):
        assert route('GET', base + '?' + options) == 'deny'


def test_model_option_order_and_boolean_combinations():
    for keys in permutations(('iim', 'include_icons', 'is_gizmo')):
        for values in product(('true', 'false'), repeat=3):
            query = '&'.join(f'{key}={value}' for key, value in zip(keys, values))
            path = '/backend-api/models?' + query
            assert route('GET', path) == route('HEAD', path) == 'read'


@pytest.mark.parametrize('options', [
    '', 'prompt=sample', 'query=false', 'unknown=true', 'iim=1',
    'is_gizmo=true&search=sample', 'is_gizmo=true&is_gizmo=false',
    'is_gizmo=true&', 'is_gizmo=%74rue', 'is_gizmo=true%26q=sample',
    'include_icons=sample', 'is_gizmo=true?query=sample',
])
def test_model_list_rejects_unrecognized_input(options):
    path = '/backend-api/models?' + options
    assert route('GET', path) == route('HEAD', path) == 'deny'
