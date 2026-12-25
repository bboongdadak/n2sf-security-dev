"""Synthetic browser requests only. No upstream traffic or model calls."""
import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_provider import fixture, raw
from test_proxy import addon, flow
import web_routes


def dispatch(addon, method, path, body=b'', **headers):
    async def unexpected(*args):
        pytest.fail('Non-prompt traffic reached the engine or the release service')
    addon.evaluate = addon.pilot_release = unexpected
    addon.route_logging = True
    f = flow()
    f.request.method, f.request.path = method, path
    f.request.headers = {'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors',
                         'sec-fetch-dest': 'empty', 'content-length': str(len(body)), **headers}
    f.request.raw_content = None
    addon.requestheaders(f)
    assert f.request.stream is False
    f.request.raw_content = body
    asyncio.run(addon.request(f))
    assert f.request.raw_content == body
    return f


def assert_held(f):
    headers = f.request.headers
    if (f.request.method != 'HEAD' and headers.get('sec-fetch-mode') == 'navigate'
            and headers.get('sec-fetch-dest') == 'document'):
        assert f.response.headers['Content-Type'] == 'text/html; charset=utf-8'
        assert b'data-action="HOLD"' in f.response.content
    else:
        assert f.response.headers['Content-Type'] == 'application/json'
        assert json.loads(f.response.content)['action'] == 'HOLD'


INIT_PATH = '/backend-api/conversation/init'
INIT_HEADERS = {'origin':'https://chatgpt.com', 'content-type':'application/json'}


def init_data():
    return dict(conversation_id=str(uuid4()), conversation_origin='web',
                model_selection=dict(picker='merged', group_id='standard', model='gpt-5',
                                     thinking_effort='standard', service_tier='standard'),
                gizmo_id=None, requested_default_model=None, system_hints=None,
                timezone='Asia/Seoul', timezone_offset_min=-540)


@pytest.mark.parametrize('root', [True, False])
def test_chat_init_skips_analysis_and_grants(addon, root):
    data = init_data()
    if root:
        data.update(conversation_id=None, requested_default_model='gpt-5')
    f = dispatch(addon, 'POST', INIT_PATH, raw(data), **INIT_HEADERS)
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['policy'] == 'chat_init'
    assert 'Asia/Seoul' not in log and str(data['conversation_id']) not in log


@pytest.mark.parametrize('changes', [
    {'messages':[]}, {'prompt':'extra'}, {'gizmo_id':'extra'}, {'system_hints':['extra']},
    {'conversation_id':'local-chatgpt:invalid'}, {'conversation_origin':'private-example'},
    {'conversation_origin':[]}, {'model_selection':{'group_id':'extra input'}},
    {'model_selection':{'group_id':'x'*25}}, {'model_selection':{'group_id':'gpt-5'}},
    {'requested_default_model':'gpt-5'}, {'timezone':'fake'}, {'timezone_offset_min':True},
    {'timezone_offset_min':841}, {'model_selection':None},
    {'model_selection':{'model':'text input'}}, {'model_selection':{'picker':'private-example'}},
    {'model_selection':{'prompt':'extra'}}, {'model_selection':{'thinking_effort':'extra'}},
])
def test_chat_init_rejects_unknown_content(addon, changes):
    data = init_data()
    if isinstance(changes.get('model_selection'), dict):
        data['model_selection'].update(changes['model_selection'])
    else:
        data.update(changes)
    assert_held(dispatch(addon, 'POST', INIT_PATH, raw(data), **INIT_HEADERS))


def test_chat_init_fast_followup(addon):
    data = init_data()
    data['model_selection'].update(group_id='latest', model='gpt-6.3-astra-wm', service_tier='fast')
    f = dispatch(addon, 'POST', INIT_PATH, raw(data), **INIT_HEADERS)
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    data['model_selection']['prompt'] = 'unexpected text'
    assert_held(dispatch(addon, 'POST', INIT_PATH, raw(data), **INIT_HEADERS))


@pytest.mark.parametrize('field,issue', [
    ('group_id', 'init_group_id'), ('model', 'init_model'), ('picker', 'init_picker'),
    ('thinking_effort', 'init_thinking_effort'), ('service_tier', 'init_service_tier'),
    ('unexpected_key', 'init_selection_fields'),
])
def test_chat_init_diagnostic_records_only_fixed_codes(addon, field, issue):
    data = init_data()
    data['model_selection'][field] = 'private value'
    assert_held(dispatch(addon, 'POST', INIT_PATH, raw(data), **INIT_HEADERS))
    log = (addon.state/'proxy-events.jsonl').read_text()
    event = json.loads(log)
    assert (event['reason_code'], event['detail_code']) == ('chat_init_unverified', issue)
    assert all(value not in log for value in ('private value', 'unexpected_key', data['conversation_id']))


@pytest.mark.parametrize('method,suffix,headers', [
    ('POST','?q=x',{}), ('PUT','',{}), ('POST','',{'origin':'https://other.invalid'}),
    ('POST','',{'content-type':'text/plain'}), ('POST','',{'sec-fetch-site':'cross-site'}),
    ('POST','',{'x-http-method-override':'PUT'}), ('POST','',{'transfer-encoding':'chunked'}),
])
def test_chat_init_only_allows_same_origin_json(addon, method, suffix, headers):
    assert_held(dispatch(addon, method, INIT_PATH+suffix, raw(init_data()), **{**INIT_HEADERS, **headers}))


def test_chat_init_rejects_duplicate_and_malformed_fields(addon):
    body = raw(init_data())
    for invalid in (b'{"system_hints":null,'+body[1:], b'{', b'[]', body+b' '*2048):
        assert_held(dispatch(addon, 'POST', INIT_PATH, invalid, **INIT_HEADERS))


def test_single_chat_visibility_update_is_not_a_prompt(addon):
    chat=str(uuid4())
    path='/backend-api/conversation/'+chat
    f=dispatch(addon,'PATCH',path,b'{"is_visible": false}',
               **{'content-type':'application/json; charset=utf-8', 'origin':'https://chatgpt.com'})
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    f.response=SimpleNamespace(status_code=200)
    addon.response(f)
    log=(addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['policy']=='chat_update' and chat not in log


PROFILE_PAGE = '/backend-api/profiles/me/page'
PROFILE_SWITCHES = ('include_search_visibility=true', 'metadata_only=false')


@pytest.mark.parametrize('options', [PROFILE_SWITCHES, PROFILE_SWITCHES[::-1]])
def test_same_origin_profile_page_lookup(addon, options):
    f = dispatch(addon, 'GET', PROFILE_PAGE + '?' + '&'.join(options))
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    record = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(record)['policy'] == 'read' and json.loads(record)['category'] == 'profile'
    assert 'include_search_visibility' not in record and 'metadata_only' not in record


@pytest.mark.parametrize('method,path,query,body,headers', [
    ('GET', PROFILE_PAGE, 'include_search_visibility=private&metadata_only=true', b'', {}),
    ('GET', PROFILE_PAGE, 'include_search_visibility=true&metadata_only=private', b'', {}),
    ('GET', PROFILE_PAGE, 'include_search_visibility=true&metadata_only=false&prompt=private', b'', {}),
    ('GET', PROFILE_PAGE, 'include_search_visibility=true&metadata_only=false&include_search_visibility=false', b'', {}),
    ('GET', PROFILE_PAGE, 'include_search_visibility=true&query=false', b'', {}),
    ('GET', PROFILE_PAGE, '&'.join(PROFILE_SWITCHES), b'private', {}),
    ('GET', PROFILE_PAGE, '&'.join(PROFILE_SWITCHES), b'', {'sec-fetch-site':'cross-site'}),
    ('GET', PROFILE_PAGE, '&'.join(PROFILE_SWITCHES), b'', {'sec-fetch-mode':'navigate', 'sec-fetch-dest':'document'}),
    ('GET', PROFILE_PAGE, '&'.join(PROFILE_SWITCHES), b'', {'x-http-method-override':'POST'}),
    ('GET', PROFILE_PAGE + '/other', '&'.join(PROFILE_SWITCHES), b'', {}),
    ('POST', PROFILE_PAGE, '&'.join(PROFILE_SWITCHES), b'', {}),
])
def test_profile_lookup_does_not_exempt_other_data(addon, method, path, query, body, headers):
    assert_held(dispatch(addon, method, path + '?' + query, body, **headers))


PHOTO = '/backend-api/estuary/public_content/enc/eyJ' + 'A' * 432 + '='


def load_profile_image_ref(addon, source='/backend-api/profiles/me', key='profile_picture_url', ref=PHOTO):
    page = dispatch(addon, 'GET', source)
    page.response = SimpleNamespace(status_code=200, headers={'content-type':'application/json; charset=utf-8'},
                                    content=raw({key:'https://chatgpt.com' + ref}))
    addon.response(page)


@pytest.mark.parametrize('source', ['/backend-api/me', '/backend-api/profiles/me', PROFILE_PAGE])
def test_profile_image_read_bound_to_upstream_reference(addon, source):
    assert_held(dispatch(addon, 'GET', PHOTO))
    load_profile_image_ref(addon, source)
    photo = dispatch(addon, 'GET', PHOTO)
    assert photo.response is None
    photo.response = SimpleNamespace(status_code=200, headers={'content-type':'image/jpeg'})
    addon.response(photo)
    assert photo.response.status_code == 200
    assert all(isinstance(ref, bytes) and len(ref) == 32 for ref in addon.profile_images)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    denied, source_event, image = map(json.loads, log.splitlines())
    assert not denied['registered'] and source_event['photo_reference'] == 'registered'
    assert image['category'] == 'profile' and image['registered'] and image['image_response']
    assert image['upstream_status'] == 200 and image['same_origin'] and image['cors'] and image['empty_dest']
    assert 'eyJ' not in log and 'eyJ' not in (addon.state/'proxy-events.jsonl').read_text()


@pytest.mark.parametrize('source,key', [
    ('/backend-api/conversations', 'profile_picture_url'), ('/backend-api/me', 'bio'),
    ('/backend-api/me', 'display_name'), ('/backend-api/profile', 'picture'),
])
def test_arbitrary_string_is_not_a_profile_image(addon, source, key):
    load_profile_image_ref(addon, source, key)
    assert not addon.profile_images
    assert_held(dispatch(addon, 'GET', PHOTO))


def test_profile_image_reference_not_reusable_in_other_contexts(addon):
    load_profile_image_ref(addon)
    for method, path, body, changes in [
        ('POST', PHOTO, b'', {}), ('GET', PHOTO, b'private', {}),
        ('GET', PHOTO[:-1] + 'B', b'', {}), ('GET', PHOTO + '?q=private', b'', {}),
        ('GET', PHOTO, b'', {'sec-fetch-site':'cross-site'}),
        ('GET', PHOTO, b'', {'x-method-override':'POST'}),
        ('GET', PHOTO, b'', {'sec-fetch-mode':'navigate', 'sec-fetch-dest':'document'}),
        ('GET', PHOTO, b'', {'transfer-encoding':'chunked'}),
        ('GET', '/backend-api/estuary/content?id=file_abcd', b'', {}),
    ]:
        assert_held(dispatch(addon, method, path, body, **changes))
    other = flow()
    other.request.path, other.request.method = PHOTO, 'GET'
    other.request.headers = {'sec-fetch-site':'same-origin', 'sec-fetch-mode':'cors', 'sec-fetch-dest':'empty'}
    other.client_conn = SimpleNamespace(_n2sf_channel='another')
    addon.requestheaders(other)
    assert_held(other)
    addon.profile_images = {key:0 for key in addon.profile_images}
    assert_held(dispatch(addon, 'GET', PHOTO))


@pytest.mark.parametrize('status,mime', [(200, 'text/html'), (200, 'application/json'), (302, 'image/png')])
def test_profile_image_does_not_forward_other_responses(addon, status, mime):
    load_profile_image_ref(addon)
    photo = dispatch(addon, 'GET', PHOTO)
    assert photo.response is None
    photo.response = SimpleNamespace(status_code=status, headers={'content-type':mime})
    addon.response(photo)
    assert_held(photo)
    event = json.loads((addon.state/'route-diagnostics.jsonl').read_text().splitlines()[-1])
    assert event['upstream_status'] == status and event['status'] == 403


def test_profile_photo_does_not_stream_events(addon):
    load_profile_image_ref(addon)
    photo = dispatch(addon, 'GET', PHOTO)
    photo.response = SimpleNamespace(status_code=200, headers={'content-type':'text/event-stream'}, stream=False)
    addon.responseheaders(photo)
    assert photo.response.stream is False
    addon.response(photo)
    assert_held(photo)


def test_profile_reload_uses_only_recent_personal_reference(addon, monkeypatch):
    clock = SimpleNamespace(monotonic=lambda:100.0)
    monkeypatch.setitem(addon.is_profile_page.__func__.__globals__, 'time', clock)
    options = 'personal=true&metadata_only=false&include_search_visibility=true'
    page = '/backend-api/profiles/demo_owner/page?' + options
    assert_held(dispatch(addon, 'GET', page))
    profile = dispatch(addon, 'GET', '/backend-api/profiles/me')
    profile.response = SimpleNamespace(status_code=200, headers={'content-type':'application/json'},
                                       content=raw({'handle':'demo_owner','avatar':PHOTO}))
    addon.response(profile)
    clock.monotonic = lambda:189.9
    detail = dispatch(addon, 'GET', page)
    assert detail.response is None
    changed = PHOTO[:-1] + 'B'
    assert_held(dispatch(addon, 'GET', changed))
    detail.response = SimpleNamespace(status_code=200, headers={'content-type':'application/json'},
                                      content=raw({'picture':changed}))
    addon.response(detail)
    assert dispatch(addon, 'GET', changed).response is None
    assert dispatch(addon, 'GET', PHOTO).response is None
    for path in (page.replace('demo_owner','other_user'), page.replace('personal=true','q=true'),
                 page.replace('personal=true','personal=private'), page + '&personal=true',
                 page.replace('/page?', '/other?'), page + '&prompt=private'):
        assert_held(dispatch(addon, 'GET', path))
    assert_held(dispatch(addon, 'GET', page, b'private'))
    assert_held(dispatch(addon, 'POST', page))
    assert_held(dispatch(addon, 'GET', page, **{'sec-fetch-site':'cross-site'}))
    clock.monotonic = lambda:190.0
    assert_held(dispatch(addon, 'GET', page))
    assert_held(dispatch(addon, 'GET', PHOTO))
    assert dispatch(addon, 'GET', changed).response is None
    refresh = dispatch(addon, 'GET', '/backend-api/profiles/me')
    refresh.response = profile.response
    addon.response(refresh)
    assert dispatch(addon, 'GET', page).response is None
    assert dispatch(addon, 'GET', PHOTO).response is None
    assert 'demo_owner' not in (addon.state/'route-diagnostics.jsonl').read_text()
    assert 'demo_owner' not in (addon.state/'proxy-events.jsonl').read_text()


def test_profile_image_cache_revalidation_needs_a_verified_reference(addon):
    load_profile_image_ref(addon)
    photo = dispatch(addon, 'GET', PHOTO, **{'if-none-match':'"cached"'})
    assert photo.response is None
    photo.response = SimpleNamespace(status_code=304, headers={})
    addon.response(photo)
    assert photo.response.status_code == 304
    assert_held(dispatch(addon, 'GET', PHOTO[:-1]+'B', **{'if-none-match':'"cached"'}))


DELETE_OPTIONS = ('delete_generated_artifacts=true', 'delete_uploaded_artifacts=true')


@pytest.mark.parametrize('options', [DELETE_OPTIONS, DELETE_OPTIONS[::-1]])
def test_single_chat_delete_is_not_a_prompt(addon, options):
    chat = str(uuid4())
    path = f'/backend-api/conversation/id/{chat}?' + '&'.join(options)
    f = dispatch(addon, 'DELETE', path, origin='https://chatgpt.com')
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=204)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    event = json.loads(log)
    assert (event['policy'], event['status']) == ('chat_delete', 204)
    assert chat not in log


@pytest.mark.parametrize('target,options,body,headers', [
    ('all', DELETE_OPTIONS, b'', {}),
    ('id/all', DELETE_OPTIONS, b'', {}),
    ('{chat}', DELETE_OPTIONS, b'', {}),
    ('id/{chat}/messages', DELETE_OPTIONS, b'', {}),
    ('id/{chat}/', DELETE_OPTIONS, b'', {}),
    ('id/{chat}', (), b'', {}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'sec-fetch-mode':'navigate'}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'sec-fetch-dest':'document'}),
    ('id/{chat}', DELETE_OPTIONS[:1], b'', {}),
    ('id/{chat}', DELETE_OPTIONS[:1]*2, b'', {}),
    ('id/{chat}', DELETE_OPTIONS + ('prompt=private',), b'', {}),
    ('id/{chat}', (DELETE_OPTIONS[0], 'delete_uploaded_artifacts=false'), b'', {}),
    ('id/{chat}', (DELETE_OPTIONS[0], 'delete_uploaded_artifacts=%74rue'), b'', {}),
    ('id/{chat}', DELETE_OPTIONS, b'{}', {'content-type':'application/json'}),
    ('id/{chat}', DELETE_OPTIONS, b'private', {'content-length':'0'}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'transfer-encoding':'chunked'}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'origin':'https://example.org'}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'sec-fetch-site':'cross-site'}),
    ('id/{chat}', DELETE_OPTIONS, b'', {'x-http-method-override':'POST'}),
])
def test_chat_delete_rejects_other_writes(addon, target, options, body, headers):
    path = '/backend-api/conversation/' + target.format(chat=uuid4())
    if options:
        path += '?' + '&'.join(options)
    f = dispatch(addon, 'DELETE', path, body, **{'origin':'https://chatgpt.com', **headers})
    assert_held(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['outcome']=='NOT_FORWARDED' and 'private' not in log


@pytest.mark.parametrize('suffix,body,changes',[
    ('', b'{"is_visible":true}', {}),
    ('', b'{"is_visible":0}', {}),
    ('', b'{"is_visible":false,"title":"private"}', {}),
    ('', b'{"is_visible":false,"is_visible":false}', {}),
    ('', b'{}', {}),
    ('?prompt=private', b'{"is_visible":false}', {}),
    ('/messages', b'{"is_visible":false}', {}),
    ('', b'{"is_visible":false}', {'origin':'https://example.org'}),
    ('', b'{"is_visible":false}', {'sec-fetch-site':'cross-site'}),
    ('', b'{"is_visible":false}', {'x-http-method-override':'DELETE'}),
])
def test_chat_update_rejects_other_writes(addon,suffix,body,changes):
    headers={'origin':'https://chatgpt.com','content-type':'application/json',**changes}
    path='/backend-api/conversation/'+str(uuid4())+suffix
    assert_held(dispatch(addon,'PATCH',path,body,**headers))


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path,dest', [
    ('/ui/bundle.abc.js?v=abcd', 'script'), ('/theme/day.css', 'style'),
    ('/work/icons/mic.svg', 'image'), ('/public/regular.woff2', 'font'),
    ('/api/v2/settings/user', 'empty'), ('/backend-api/f/conversations?offset=0&limit=20', 'empty'),
    ('/backend-api/workspaces/12345678-1234-1234-1234-123456789012/models', 'empty'),
    ('/api/v1/projects/12345678-1234-1234-1234-123456789012', 'empty'),
])
def test_browser_screen_reads(addon, method, path, dest):
    f = dispatch(addon, method, path, **{'sec-fetch-dest': dest})
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['policy'] == 'read'
    assert json.loads(log)['category'] == 'screen'
    assert '12345678' not in log and 'bundle.abc' not in log


CHAT = '12345678-1234-1234-1234-123456789012'


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path', [
    '/api/unknown',
    '/backend-api/not-registered-yet',
    '/backend-api/accounts/profile-settings',
    '/api/projects/ui-layout',
    '/backend-api/accounts/current/entitlements',
    f'/backend-api/accounts/{CHAT}/workspace/access',
    '/backend-api/gizmos/sidebar?owned_only=true&limit=20&cursor=0',
    '/backend-api/f/new-sidebar?include_pinned=true&show_hidden=false',
    '/backend-api/new-menu?locale=ko-KR&page=1',
    '/?locale=ko-KR',
    '/future-ui/v7/startup/preferences/',
])
def test_unlisted_browser_reads_are_forwarded_by_shape(addon, method, path):
    def unexpected(req):
        pytest.fail('A screen read should not check the submission session')
    addon.session_control = unexpected
    f = dispatch(addon, method, path)
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['policy'] == 'read'
    assert not any(value in log for value in (CHAT, 'new-menu', 'owned_only', 'ko-KR'))


def test_same_site_navigation_does_not_need_a_menu_entry(addon):
    f = dispatch(addon, 'GET', '/workspace/panels', **{
        'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document',
    })
    assert f.response is None and 'n2sf_browser_event' not in f.metadata


@pytest.mark.parametrize('path', ['/backend-api/conversations', '/backend-api/future-panel'])
def test_list_read_uses_value_types_without_registering_each_switch(addon, path):
    options = ('compact=true&pinFavorites=false&expanded=false&is_archived=false'
               '&is_starred=false&limit=28&order=updated&offset=0')
    f = dispatch(addon, 'GET', path + '?' + options)
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    data = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(data)['policy'] == 'read'
    assert all(part not in data for part in ('compact', 'pinFavorites', 'expanded', 'updated'))


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('query', [
    'client=browser&flag=false&pin=false&is_archived=false&is_starred=false&limit=28&order=updated&offset=0',
    'offset=0&limit=28&order=updated&is_archived=false&is_starred=false&include_group=personal',
    'depth=7&include_archived=false',
    'depth=5&limit=20&compact=true&show_all=false',
    'limit=1000&include_hidden=false',
    'status=INSTALLED&limit=20',
    'show_installed=true&scope=personal',
])
def test_same_origin_menu_lists_are_reads_regardless_of_panel(addon, method, query):
    panel = f'/backend-api/panel-{uuid4().hex}'
    f = dispatch(addon, method, panel + '?' + query)
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()


@pytest.mark.parametrize('query', [
    'include_archived=true&searchText=42', 'include_archived=true&note=5',
    'include_archived=true&depth=101', 'include_archived=true&limit=10001',
    'include_archived=true&status=two%20words', 'show_all=true&status=sample@example.com',
    'include_archived=true&other=someword', 'limit=20&status=INSTALLED&input=false',
    'limit=20&status=INSTALLED&STATUS=hidden', 'limit=20&filterText=private',
    'include_archived=true&status=active&prompt=compact', 'depth=10&other=hello',
])
def test_list_options_cannot_hide_user_input(addon, query):
    f = dispatch(addon, 'GET', '/backend-api/panel?' + query)
    assert json.loads(f.response.content)['action'] == 'HOLD'


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('ref', [
    '~self', 'task~7', 'ref_12~abc-123', '~self/threads?limit=30&include_archived=false',
    '~self/menu/list', '~self/menu/list?limit=25&include_hidden=false&status=ACTIVE',
    '~self/menu/list?limit=25&show_hidden=false&filter=AVAILABLE&direction=desc',
])
def test_menu_reference_and_collections_are_reads(addon, method, ref):
    f = dispatch(addon, method, '/backend-api/menu/' + ref)
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    details = json.loads(log)
    assert details['policy'] == 'read' and details['tilde_reference'] is True
    assert ref.split('/')[0] not in log and '/menu/' not in log


@pytest.mark.parametrize('method,path,body,headers', [
    ('GET', '/backend-api/menu/~self?query=private', b'', {}),
    ('GET', '/backend-api/menu/~self', b'private', {}),
    ('HEAD', '/backend-api/menu/~self', b'private', {}),
    ('GET', '/backend-api/menu/~self', b'', {'sec-fetch-site': 'cross-site'}),
    ('GET', '/backend-api/menu/~self', b'', {'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document'}),
    ('GET', '/backend-api/menu/~self', b'', {'x-http-method-override': 'POST'}),
    ('GET', '/backend-api/menu/~self/extra.js', b'', {}),
    ('GET', '/backend-api/menu/~self/threads?query=test', b'', {}),
    ('GET', '/backend-api/menu/~self/threads?limit=25&direction=private', b'', {}),
    ('GET', '/backend-api/menu/~self/threads?limit=25&text=true', b'', {}),
    ('GET', '/backend-api/menu/~self/threads?limit=25', b'private', {}),
    ('GET', '/backend-api/menu/~self/search', b'', {}),
    ('GET', '/backend-api/menu/~self/other~ref', b'', {}),
    ('POST', '/backend-api/menu/~self/threads?limit=25', b'{}', {'content-type': 'application/json'}),
    ('GET', '/backend-api/menu/%7Eself', b'', {}),
    ('GET', '/backend-api/menu/~../other', b'', {}),
    ('GET', '/backend-api/menu/~search', b'', {}),
    ('GET', '/backend-api/menu/send~123', b'', {}),
    ('GET', '/backend-api/conversation/~self', b'', {}),
    ('GET', '/backend-api/search/~self', b'', {}),
    ('GET', '/ui/menu/~self', b'', {}),
    ('POST', '/backend-api/menu/~self', b'{}', {'content-type': 'application/json'}),
    ('PUT', '/backend-api/menu/~self', b'private', {}),
])
def test_menu_reference_does_not_authorize_user_data(addon, method, path, body, headers):
    f = dispatch(addon, method, path, body, **headers)
    assert f.response.status_code == 403
    assert_held(f)


THREAD = '/backend-api/panels/threads/thread_1f28ce/messages'


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('limit', [1, 30, 100])
def test_thread_message_list_reads_do_not_request_release(addon, method, limit):
    f = dispatch(addon, method, THREAD + f'?limit={limit}')
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['category'] == 'message_list'
    assert 'thread_1f28ce' not in log and '/panels/' not in log
    assert not (addon.state/'proxy-events.jsonl').exists()


@pytest.mark.parametrize('method,path,body,headers', [
    ('GET', THREAD, b'', {}),
    ('GET', THREAD + '?limit=0', b'', {}),
    ('GET', THREAD + '?limit=101', b'', {}),
    ('GET', THREAD + '?limit=30&limit=10', b'', {}),
    ('GET', THREAD + '?limit=30&query=private', b'', {}),
    ('GET', THREAD + '?limit=30&other=true', b'', {}),
    ('GET', THREAD + '/submit?limit=30', b'', {}),
    ('GET', THREAD.replace('thread_1f28ce', 'private') + '?limit=30', b'', {}),
    ('GET', THREAD.replace('thread_1f28ce', '12345678') + '?limit=30', b'', {}),
    ('GET', THREAD.replace('panels', 'send') + '?limit=30', b'', {}),
    ('GET', THREAD.replace('backend-api', 'other') + '?limit=30', b'', {}),
    ('GET', THREAD + '?limit=30', b'', {'sec-fetch-site': 'cross-site'}),
    ('GET', THREAD + '?limit=30', b'', {'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document'}),
    ('GET', THREAD + '?limit=30', b'', {'x-http-method-override': 'POST'}),
    ('GET', THREAD + '?limit=30', b'private', {}),
    ('HEAD', THREAD + '?limit=30', b'private', {}),
    ('POST', THREAD + '?limit=30', b'{"text":"private"}', {'content-type': 'application/json'}),
    ('PUT', THREAD + '?limit=30', b'private', {}),
])
def test_thread_message_list_rejects_writes_and_non_paging_queries(addon, method, path, body, headers):
    f = dispatch(addon, method, path, body, **headers)
    assert f.response.status_code == 403
    assert_held(f)


def test_extended_list_options_require_api_fetch_with_empty_body(addon):
    path = '/backend-api/plugins?limit=1000&include_hidden=false'
    for method, target, content, headers in [
        ('GET', path, b'', {'sec-fetch-site': 'cross-site'}),
        ('GET', path, b'', {'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document'}),
        ('GET', path, b'private', {}), ('HEAD', path, b'private', {}),
        ('GET', '/other?limit=1000&include_hidden=false', b'', {}),
        ('GET', path, b'', {'x-method-override': 'POST'}),
        ('POST', path, b'{}', {'content-type': 'application/json'}),
    ]:
        f = dispatch(addon, method, target, content, **headers)
        assert_held(f)


def test_unknown_option_diagnostics_hide_names_and_values(addon):
    f = dispatch(addon, 'GET', '/backend-api/conversations?compact=true&limit=20&sample=private-example')
    assert f.response.status_code == 403
    data = (addon.state/'route-diagnostics.jsonl').read_text()
    details = json.loads(data)
    assert details['query_types'] == ['boolean', 'number', 'other']
    assert details['query_issue'] == 'unverified_option'
    assert all(part not in data for part in ('compact', 'sample', 'private-example', '=true'))


@pytest.mark.parametrize('query,issue', [
    ('limit=999', 'option_range'), ('limit=5&limit=8', 'invalid_or_duplicate_field'),
    ('searchText=private', 'input_field'), ('workspace_id=private', 'reference_format'),
    ('view=untrusted', 'unverified_option'), ('last_n_days=5000', 'count_range'),
    ('view=recent&displayMode=dense&query=test', 'input_field'),
])
def test_read_diagnostic_explains_first_failure_without_option_values(addon, query, issue):
    f = dispatch(addon, 'GET', '/backend-api/conversations?' + query)
    assert f.response.status_code == 403
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(log)['query_issue'] == issue
    assert not any(v in log for v in ('private', 'searchText', 'last_n_days', 'displayMode', 'recent', 'dense'))


def test_new_panel_can_read_but_cannot_submit_without_review(addon):
    # Generate names after the rules are loaded. No menu or switch can be pre-registered.
    path = f'/backend-api/panel-{uuid4().hex}?flag_{uuid4().hex}=true&limit=20'
    assert dispatch(addon, 'GET', path).response is None
    search = dispatch(addon, 'GET', path + '&q=private-example')
    submit = dispatch(addon, 'POST', path, raw(fixture()), **{'content-type': 'application/json'})
    upload = dispatch(addon, 'POST', path, b'private-example', **{'content-type': 'application/pdf'})
    for f, action in ((search, 'HOLD'), (submit, 'HOLD'), (upload, 'BLOCK')):
        assert f.response.status_code == 403
        assert json.loads(f.response.content)['action'] == action


@pytest.mark.parametrize('selector', ['all', 'default', 'null', 'none', '%5B%5D'])
def test_typed_list_options_work_across_panels(addon, selector):
    options = (f'view_{uuid4().hex}={selector}&compact=false&expanded=true&is_archived=false'
               '&is_starred=false&limit=28&order=updated&offset=0')
    for base in ('/backend-api/conversations', '/backend-api/future-panel'):
        assert dispatch(addon, 'GET', base + '?' + options).response is None
        assert dispatch(addon, 'GET', base + '?item_count=10&compact=true').response is None
        assert dispatch(addon, 'GET', base + '?workspace_id=' + CHAT).response is None


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
def test_screen_controls_work_with_and_without_paging(addon, method):
    # Match the redacted field types of the rejected list. No real URL or data.
    panel = '/backend-api/panel-' + uuid4().hex
    flags = 'compact=false&expanded=true&is_archived=false&is_starred=false'
    paging = 'limit=28&order=updated&offset=0'
    for path in ('/backend-api/conversations', panel):
        for selector in ('client=web', 'displayMode=compact', f'panel_{uuid4().hex}_view=recent',
                         'layout=compact', 'view=recent&displayMode=dense', 'displayMode=compact&layout=summary'):
            for params in ((selector,), (selector, flags), (selector, flags, paging), (paging, selector, flags)):
                f = dispatch(addon, method, path + '?' + '&'.join(params))
                assert f.response is None and 'n2sf_browser_event' not in f.metadata
        assert dispatch(addon, method, path + '/recent?last_n_days=7&compact=false').response is None
    assert not (addon.state/'proxy-events.jsonl').exists()


@pytest.mark.parametrize('field', [
    'query=hello', 'searchText=hello', 'promptMode=hello', 'user_input_view=hello',
    'note=hello', 'other=hello', 'client=hello', 'platform=hello', 'view=hello%20world', 'view=private-example',
    'view=value123', 'view=' + 'a'*25, 'displayMode=compact&layout=untrusted',
    'view=hello', 'query=compact', 'view=recent&VIEW=dense', 'searchText=recent',
    'view=recent&view=recent', 'limit=20', 'days=100000', 'days=abc',
])
def test_pagination_does_not_override_input_checks(addon, field):
    path = '/backend-api/conversations?offset=0&limit=28&order=updated&compact=false&' + field
    f = dispatch(addon, 'GET', path)
    assert f.response.status_code == 403 and json.loads(f.response.content)['action'] == 'HOLD'


def test_display_selector_is_not_a_submission_grant(addon):
    path = '/backend-api/conversations?view=recent&offset=0&limit=28&order=updated'
    assert dispatch(addon, 'GET', path).response is None
    for method, content, headers in [
        ('GET', b'', {'sec-fetch-site': 'cross-site'}), ('GET', b'private', {}),
        ('POST', b'{}', {'content-type': 'application/json'}), ('PUT', b'private', {}),
    ]:
        assert dispatch(addon, method, path, content, **headers).response.status_code == 403
    assert dispatch(addon, 'GET', '/backend-api/anything?view=recent').response is None
    assert dispatch(addon, 'GET', '/backend-api/anything?view=recent&text=private').response.status_code == 403


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path', [
    '/backend-api/accounts',
    f'/backend-api/accounts/{CHAT}',
    f'/backend-api/accounts/{CHAT}/settings/user',
    f'/backend-api/workspaces/{CHAT}/models?include_icons=true',
    '/backend-api/voices',
    '/backend-api/settings/voice',
    '/backend-api/conversations/sidebar?limit=28&offset=0&order=updated',
    '/backend-api/conversations/pinned?limit=10',
    f'/backend-api/conversations?limit=20&cursor={CHAT}',
    f'/backend-api/f/conversation/{CHAT}',
    f'/backend-api/conversation/{CHAT}?timezone_offset_min=-540',
    f'/backend-api/f/conversation/{CHAT}/stream_status?view=recent&layout=compact',
    '/backend-api/models?futureFlag=true&layout=compact',
    '/backend-api/conversations?layout=compact',
    '/backend-api/conversations?view=recent&compact=true&pinFavorites=false&is_archived=false&is_starred=false&limit=28&order=updated&offset=0',
])
def test_chatgpt_screen_apis_need_no_decision_or_grant(addon, method, path):
    f = dispatch(addon, method, path)
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    details = json.loads(log)
    assert details['policy'] == 'read'
    if '/conversation/' in path:
        assert details['category'] == 'history'
    if 'cursor=' in path:
        assert details['query_fields'] == ['limit', 'cursor']
    assert CHAT not in log and '-540' not in log


@pytest.mark.parametrize('path,dest', [
    ('/unauth-mweb/assets/shared-sidebar-7fTKgNZN.svg', 'image'),
    ('/unauth-mweb/assets/home-abc123.js', 'script'),
    ('/unauth-mweb/favicon.ico', 'image'),
    ('/cdn/assets/startup-v2/optimized/assets/async/model-picker.abc123.js', 'script'),
    ('/cdn/assets/startup-v2/optimized/assets/voice.svg', 'image'),
])
def test_chatgpt_page_assets_skip_prompt_analysis(addon, path, dest):
    f = dispatch(addon, 'GET', path, **{'sec-fetch-dest': dest, 'sec-fetch-mode': 'no-cors'})
    assert f.response is None and not (addon.state/'proxy-events.jsonl').exists()


@pytest.mark.parametrize('method,path,body,headers', [
    ('GET', '/backend-api/accounts/private-example%40example.test', b'', {}),
    ('GET', '/backend-api/voices?prompt=private-example', b'', {}),
    ('GET', '/backend-api/settings/voice', b'private-example', {}),
    ('GET', '/backend-api/voices', b'', {'sec-fetch-site':'cross-site'}),
    ('GET', '/backend-api/conversations/sidebar?limit=10&search=private-example', b'', {}),
    ('GET', '/backend-api/conversations?cursor=private-example', b'', {}),
    ('GET', f'/backend-api/conversation/{CHAT}?timezone_offset_min=841', b'', {}),
    ('GET', f'/backend-api/f/conversation/{CHAT}?prompt=private-example', b'', {}),
    ('GET', '/backend-api/f/conversation/prepare', b'', {}),
    ('GET', '/backend-anon/conversation/private-example.svg', b'', {'sec-fetch-dest':'image'}),
    ('GET', '/unauth-mweb/conversation/private-example.js', b'', {'sec-fetch-dest':'script'}),
    ('POST', '/unauth-mweb/conversation/prepare', b'{}', {'content-type':'application/json'}),
    ('POST', '/unauth-mweb/conversation', b'{"prompt":"private-example"}', {'content-type':'application/json'}),
    ('POST', '/backend-api/conversations/sidebar', b'{"prompt":"private-example"}', {'content-type':'application/json'}),
    ('GET', '/api/settings', b'', {'sec-fetch-site':'cross-site'}),
    ('GET', '/api/settings', b'', {'sec-fetch-mode':'navigate'}),
    ('GET', '/api/settings', b'private-example', {}),
    ('HEAD', '/api/settings?search=private-example', b'', {}),
    ('GET', '/api/history?limit=20&limit=10', b'', {}),
    ('GET', '/api/history?limit=101', b'', {}),
    ('GET', '/api/projects/search/private-example', b'', {}),
    ('GET', '/api/models?prompt=private-example', b'', {}),
    ('GET', '/api/unknown', b'private-example', {}),
    ('HEAD', '/api/unknown', b'private-example', {}),
    ('GET', '/api/unknown', b'', {'sec-fetch-site': 'cross-site'}),
    ('GET', '/api/unknown', b'', {'sec-fetch-dest': ''}),
    ('GET', '/api/unknown?value=private-example', b'', {}),
    ('GET', '/api/unknown?prompt=true', b'', {}),
    ('GET', '/api/unknown?keyword=compact', b'', {}),
    ('GET', '/api/unknown?panel=recent&question=grid', b'', {}),
    ('GET', '/api/unknown?note=arbitrary', b'', {}),
    ('GET', '/api/unknown?view=recent&layout=compact', b'private-example', {}),
    ('GET', '/api/unknown?view=recent&layout=compact', b'', {'x-method-override':'POST'}),
    ('GET', '/backend-api/conversations?view=recent', b'', {'sec-fetch-site':'cross-site'}),
    ('GET', '/backend-api/conversations?view=recent&query=test', b'', {}),
    ('GET', '/backend-api/conversations?layout=compact&layout=compact', b'', {}),
    ('GET', '/backend-api/conversations?layout=compact&other=private-example', b'', {}),
    ('GET', '/backend-api/conversations?layout=compact&limit=101', b'', {}),
    ('GET', '/backend-api/conversations?compact=true&search=false', b'', {}),
    ('GET', '/backend-api/conversations?compact=true&compact=false', b'', {}),
    ('GET', '/backend-api/conversations?limit=false', b'', {}),
    ('GET', '/backend-api/conversations?compact=private-example', b'', {}),
    ('GET', '/backend-api/conversations?q=false', b'', {}),
    ('GET', '/backend-api/conversations?search=all', b'', {}),
    ('GET', '/backend-api/conversations?title=default', b'', {}),
    ('GET', '/backend-api/conversations?item_count=12345678', b'', {}),
    ('GET', '/backend-api/conversations?workspace_id=private-example', b'', {}),
    ('GET', '/backend-api/conversations?view=private-example&offset=0&limit=28&order=updated', b'', {}),
    ('GET', '/backend-api/conversations?compact=true&query=private-example', b'', {}),
    ('GET', '/backend-api/conversations?timezone_offset_min=false', b'', {}),
    ('GET', '/api/unknown?user_input=true', b'', {}),
    ('GET', '/api/unknown?q=42', b'', {}),
    ('GET', '/api/unknown?%71=private-example', b'', {}),
    ('GET', '/api/unknown?include_pinned=private-example', b'', {}),
    ('GET', '/api/unknown?include_pinned=true&include_pinned=false', b'', {}),
    ('GET', '/api/unknown?limit=10&input=private-example', b'', {}),
    ('GET', '/api/unknown?limit=10%26q%3Dprivate-example', b'', {}),
    ('GET', '/api/unknown/../other', b'', {}),
    ('GET', '/api/unknown//other', b'', {}),
    ('GET', '/backend-api/f/conversation', b'', {}),
    ('GET', '/backend-api/conversation/private-example', b'', {}),
    ('GET', '/backend-api/submit/private-example', b'', {}),
    ('GET', '/api/upload/private-example', b'', {}),
    ('GET', '/api/unknown', b'', {'upgrade': 'websocket'}),
    ('GET', '/api/unknown', b'', {'content-encoding': 'gzip'}),
    ('GET', '/api/unknown', b'', {'x-http-method-override': 'POST'}),
    ('HEAD', '/backend-api/models', b'', {'x-method-override': 'PUT'}),
    ('GET', '/ui/logo.svg?value=private-example', b'', {'sec-fetch-dest':'image'}),
    ('GET', '/ui/logo.svg', b'', {'sec-fetch-dest':'script'}),
    ('GET', '/ui/%2e%2e/logo.svg', b'', {'sec-fetch-dest':'image'}),
    ('GET', '/backend-api/conversation/private-example.svg', b'', {'sec-fetch-dest':'image'}),
    ('GET', '/c/private-example.svg', b'', {'sec-fetch-dest':'image'}),
    ('GET', '/api/history', b'', {'upgrade':'websocket'}),
    ('POST', '/api/settings', b'{"prompt":"private-example"}', {'content-type':'application/json'}),
    ('POST', '/api/unknown', b'{"attachments":[]}', {'content-type':'application/json'}),
    ('POST', '/api/unknown', b'{"attachments":[], "attachments":[1]}', {'content-type':'application/json'}),
])
def test_unknown_or_unverified_requests_are_held(addon, method, path, body, headers):
    f = dispatch(addon, method, path, body, **headers)
    assert f.response.status_code == 403 and json.loads(f.response.content)['action'] == 'HOLD'
    for name in ('proxy-events.jsonl', 'route-diagnostics.jsonl'):
        log = (addon.state/name).read_text()
        assert 'private-example' not in log and json.loads(log)['outcome'] == 'NOT_FORWARDED'


@pytest.mark.parametrize('method,path,mime,body,kind', [
    ('POST', '/upload', 'application/json', b'{}', 'file'),
    ('POST', '/backend-api/files', 'application/json', b'{}', 'file'),
    ('POST', '/unknown', 'multipart/form-data; boundary=demo', b'private-example', 'file'),
    ('PUT', '/unknown', 'application/pdf', b'private-example', 'file'),
    ('PATCH', '/unknown', 'application/octet-stream', b'x'*65537, 'file'),
    ('POST', '/unknown', 'Audio/WebM; codecs=opus', b'private-example', 'audio'),
    ('POST', '/api/transcriptions', 'multipart/form-data', b'private-example', 'audio'),
    ('POST', '/backend-api/f/conversation', 'application/json',
     raw({'messages':[{'metadata':{'attachments':[{'name':'private-example'}]}}]}), 'file'),
    ('POST', '/backend-api/conversation', 'application/json',
     raw({'messages':[{'content':{'parts':[{'content_type':'audio_asset_pointer'}]}}]}), 'audio'),
    ('POST', '/unknown', 'application/json', raw({'files':['private-example']}), 'file'),
    ('POST', '/unknown', 'application/json', raw({'audio':{'data':'private-example'}}), 'audio'),
])
def test_uploads_are_blocked_without_prompt_grants(addon, method, path, mime, body, kind):
    f = dispatch(addon, method, path, body, **{'content-type': mime})
    assert f.response.status_code == 403
    event = json.loads((addon.state/'proxy-events.jsonl').read_text())
    assert (event['action'], event['reason_code']) == ('BLOCK', kind + '_upload_blocked')
    assert event['outcome'] == 'NOT_FORWARDED' and event['stage'] == kind
    diagnostic = (addon.state/'route-diagnostics.jsonl').read_text()
    assert json.loads(diagnostic)['policy'] == json.loads(diagnostic)['category'] == kind
    assert 'private-example' not in diagnostic and 'private-example' not in str(event)


@pytest.mark.parametrize('path', ['/backend-api/conversation', '/backend-api/f/conversation'])
def test_plain_prompt_mentioning_media_still_gets_a_decision(addon, path):
    prompt = '파일과 음성의 차이, {"attachments":["example"]}의 의미를 알려주세요.'
    payload = fixture()
    payload['messages'][0]['content']['parts'] = [prompt]
    f = flow()
    f.request.path = path
    f.request.headers.update({'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty'})
    f.request.raw_content = raw(payload)
    checked = []
    async def evaluate(req):
        checked.append(req.prompt)
        return SimpleNamespace(action='HOLD', reason_code='test_review')
    addon.evaluate = evaluate
    addon.requestheaders(f)
    asyncio.run(addon.request(f))
    assert checked == [prompt]
    assert json.loads(f.response.content)['reason_code'] == 'test_review'


def test_prefilter_runs_once_even_when_logging(addon, monkeypatch):
    original = web_routes.prefilter
    calls = []

    def count(method, path, headers):
        calls.append(method)
        return original(method, path, headers)

    monkeypatch.setattr(web_routes, 'prefilter', count)
    read = dispatch(addon, 'GET', '/backend-api/conversations?layout=compact')
    assert read.response is None
    assert calls == ['GET']
    held = dispatch(addon, 'GET', '/backend-api/conversations?layout=compact&q=hello')
    assert held.response.status_code == 403
    assert calls == ['GET', 'GET']


@pytest.mark.parametrize('segment,feature', [
    ('dots', 'dots'), ('projects', 'projects'), ('gizmos', 'projects'),
    ('plugins', 'plugins'), ('connectors', 'plugins'), ('conversations', 'history'),
    ('private-example', None),
])
def test_denied_read_diagnostics_use_only_coarse_labels(addon, segment, feature):
    f = dispatch(addon, 'GET', f'/backend-api/{segment}/private-example?private_key=private-value&limit=500')
    assert f.response.status_code == 403
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    data = json.loads(log)
    assert data['feature'] == feature
    assert 'private' not in log and '500' not in str(data['option_groups'])


@pytest.mark.parametrize('suffix,headers,reason', [
    ('/search/private', {}, 'input_path'),
    ('/conversation/private', {}, 'conversation_reference'),
    ('/private', {'sec-fetch-site': 'cross-site'}, 'other_origin'),
    ('/private', {'sec-fetch-mode': 'navigate'}, 'fetch_context'),
    ('/private', {'sec-fetch-dest': 'script'}, 'resource_type'),
])
def test_read_context_issue_never_includes_a_private_path(addon, suffix, headers, reason):
    f = dispatch(addon, 'GET', '/backend-api/apps' + suffix, **headers)
    assert f.response.status_code == 403
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    details = json.loads(log)
    assert details['feature'] == 'plugins'
    assert details['read_issue'] == reason and details['query_issue'] is None
    assert 'private' not in log


def test_display_options_cannot_approve_a_prompt(addon):
    for path in ('/backend-api/f/conversation', '/backend-api/conversation'):
        for method in ('POST', 'PUT'):
            candidate = dispatch(addon, method, path + '?view=recent', raw(fixture()),
                                 **{'content-type': 'application/json'})
            assert json.loads(candidate.response.content)['action'] == 'HOLD'
        override = dispatch(addon, 'POST', path, raw(fixture()),
                            **{'content-type': 'application/json', 'x-http-method-override': 'GET'})
        assert json.loads(override.response.content)['action'] == 'HOLD'


# Only login navigation, session controls, and a bounded sign-in form may skip decisions.
DOCUMENT = {'sec-fetch-mode':'navigate', 'sec-fetch-dest':'document', 'sec-fetch-site':'cross-site'}
LOGIN_FORM = {'origin':'https://chatgpt.com', 'content-type':'application/x-www-form-urlencoded;charset=UTF-8'}
SIGNIN = '/api/auth/signin/openai?prompt=login&screen_hint=login_or_signup'
GOOGLE_CLICK = {**DOCUMENT, 'sec-fetch-site':'same-origin', 'sec-fetch-user':'?1'}
GOOGLE_ENTRY = ('/auth/login_with?callback_path=%2F&connection=google-oauth2&screen_hint=login_or_signup'
                '&ext-web-mobile-direct-social-login=true&auth_session_logging_id=12345678-1234-1234-1234-123456789012'
                '&ext-oai-did=87654321-4321-4321-4321-210987654321')
GOOGLE_SIGNIN = ('/api/auth/signin/openai?prompt=login&screen_hint=login_or_signup'
                 '&auth_session_logging_id=12345678-1234-1234-1234-123456789012&connection=google-oauth2'
                 '&ext-web-mobile-direct-social-login=true')
CALLBACK = '/api/auth/callback/openai?code=exampleCode12345678&state=exampleState12345678&scope=openid+email'
BODY = b'csrfToken=exampleToken1234567890&callbackUrl=https%3A%2F%2Fchatgpt.com%2F&json=true'


@pytest.mark.parametrize('method,path,body,headers', [
    ('GET', '/auth/login', b'', {**DOCUMENT, 'sec-fetch-site':'none'}),
    ('GET', '/api/auth/session', b'', {}),
    ('GET', '/api/auth/providers', b'', {}),
    ('GET', '/api/auth/csrf', b'', {}),
    ('GET', '/', b'', DOCUMENT),
    ('GET', GOOGLE_ENTRY, b'', GOOGLE_CLICK),
    ('GET', GOOGLE_ENTRY.replace('=true', '=false'), b'', GOOGLE_CLICK),
    ('GET', CALLBACK, b'', DOCUMENT),
    ('GET', CALLBACK.replace('openai?', 'auth0?'), b'', DOCUMENT),
    ('POST', SIGNIN, BODY, LOGIN_FORM),
    ('POST', SIGNIN + '&ext-oai-did=' + str(uuid4()) + '&auth_session_logging_id=' + str(uuid4()),
     BODY, LOGIN_FORM),
    ('POST', '/api/auth/signout', BODY, LOGIN_FORM),
])
def test_login_passes_unchanged_without_analysis(addon, method, path, body, headers):
    f = dispatch(addon, method, path, body, **headers)
    assert f.response is None and f.request.path == path
    assert not (addon.state / 'proxy-events.jsonl').exists()


@pytest.mark.parametrize('method,path,body,headers', [
    ('GET', GOOGLE_ENTRY, b'private', GOOGLE_CLICK),
    ('POST', GOOGLE_ENTRY, BODY, LOGIN_FORM),
    ('HEAD', GOOGLE_ENTRY, b'', GOOGLE_CLICK),
    ('GET', GOOGLE_ENTRY, b'', {**DOCUMENT, 'sec-fetch-site':'same-origin'}),
    ('GET', GOOGLE_ENTRY, b'', {**GOOGLE_CLICK, 'sec-fetch-site':'cross-site'}),
    ('GET', GOOGLE_ENTRY, b'', {**GOOGLE_CLICK, 'sec-fetch-mode':'cors'}),
    ('GET', GOOGLE_ENTRY, b'', {**GOOGLE_CLICK, 'sec-fetch-dest':'iframe'}),
    ('GET', '/?q=private', b'', DOCUMENT),
    ('GET', '/backend-api/accounts', b'', DOCUMENT),
    ('GET', '/auth/login?next=https%3A%2F%2Fexample.org', b'', DOCUMENT),
    ('GET', '/api/auth/csrf?prompt=private', b'', {}),
    ('GET', '/api/auth/callback/unknown?code=fake&state=fake', b'', DOCUMENT),
    ('GET', CALLBACK, b'', {}),
    ('GET', CALLBACK, b'private', DOCUMENT),
    ('GET', CALLBACK + '&code=other', b'', DOCUMENT),
    ('GET', CALLBACK + '&prompt=private', b'', DOCUMENT),
    ('GET', CALLBACK.replace('state=', 'other='), b'', DOCUMENT),
    ('POST', SIGNIN, BODY, {**LOGIN_FORM, 'origin':'https://example.org'}),
    ('POST', SIGNIN, BODY, {**LOGIN_FORM, 'sec-fetch-site':'cross-site'}),
    ('POST', SIGNIN, BODY, {**LOGIN_FORM, 'x-http-method-override':'POST'}),
    ('POST', SIGNIN, BODY, {**LOGIN_FORM, 'content-encoding':'gzip'}),
    ('POST', SIGNIN, b'{"messages":["private"]}', {**LOGIN_FORM, 'content-type':'application/json'}),
    ('POST', SIGNIN.replace('prompt=login','prompt=private'), BODY, LOGIN_FORM),
    ('POST', SIGNIN, BODY + b'&messages=private', LOGIN_FORM),
    ('POST', SIGNIN, BODY + b'&%63srfToken=private', LOGIN_FORM),
    ('POST', SIGNIN, BODY + b'&password=private', LOGIN_FORM),
    ('POST', SIGNIN, BODY.replace(b'chatgpt.com',b'chatgpt.com.example.org'), LOGIN_FORM),
    ('POST', SIGNIN, b'csrfToken=%ZZ', LOGIN_FORM),
    ('POST', SIGNIN, b'csrfToken=' + b'X'*8192, LOGIN_FORM),
    ('POST', SIGNIN, b'', LOGIN_FORM),
    ('POST', '/api/auth/anything', BODY, LOGIN_FORM),
    ('POST', '/api/auth/session', BODY, LOGIN_FORM),
])
def test_login_never_passes_unverified_data(addon, method, path, body, headers):
    f = dispatch(addon, method, path, body, **headers)
    assert f.response.status_code in (403,413)
    assert_held(f)


@pytest.mark.parametrize('path', [
    '/auth/login_with', GOOGLE_ENTRY.rsplit('&', 1)[0],
    GOOGLE_ENTRY + '&prompt=private', GOOGLE_ENTRY + '&%63onnection=google-oauth2',
    GOOGLE_ENTRY.replace('%2F', '%2F%2Fexample.org'), GOOGLE_ENTRY.replace('%2F', 'https%3A%2F%2Fexample.org'),
    GOOGLE_ENTRY.replace('%2F', '%2F%3Fq%3Dprivate'), GOOGLE_ENTRY.replace('%2F', '%2F%0A'),
    GOOGLE_ENTRY.replace('google-oauth2', 'private'), GOOGLE_ENTRY.replace('login_or_signup', 'private'),
    GOOGLE_ENTRY.replace('=true', '=1'), GOOGLE_ENTRY.replace('12345678-', 'invalid-'),
    GOOGLE_ENTRY.replace('87654321-', 'invalid-'),
])
def test_social_login_rejects_unverified_options(addon, path):
    f = dispatch(addon, 'GET', path, **GOOGLE_CLICK)
    assert f.response.status_code == 403
    assert_held(f)
    assert b'<code id="code">login_social_unverified</code>' in f.response.content
    assert json.loads((addon.state / 'proxy-events.jsonl').read_text())['stage'] == 'auth'


def test_social_login_distinguishes_redirect_and_local_refusal(addon):
    f = dispatch(addon, 'GET', GOOGLE_ENTRY, **GOOGLE_CLICK)
    assert f.response is None
    f.response = SimpleNamespace(status_code=302)
    addon.response(f)
    unknown = dispatch(addon, 'GET', '/auth/unknown?prompt=private', **GOOGLE_CLICK)
    assert b'<code id="code">login_route_unrecognized</code>' in unknown.response.content
    log = (addon.state / 'route-diagnostics.jsonl').read_text()
    rows = [json.loads(line) for line in log.splitlines()]
    assert [(r['category'], r['outcome'], r['status']) for r in rows] == [
        ('login_social', 'UPSTREAM_RESPONDED', 302), ('login_unknown', 'NOT_FORWARDED', 403)]
    audit = (addon.state / 'proxy-events.jsonl').read_text()
    assert all(x not in log + audit for x in ('private', '12345678-', '87654321-', 'callback_path', 'google-oauth2'))


@pytest.mark.parametrize('method', ['GET','POST'])
def test_denied_document_uses_local_modal_without_echoing_input(addon, method):
    headers = {**DOCUMENT, 'cookie':'private-cookie', 'content-type':'application/x-www-form-urlencoded'}
    f = dispatch(addon, method, '/auth/unknown?state=private-state',
                 b'password=private-form' if method == 'POST' else b'', **headers)
    assert f.response.status_code == 403
    assert_held(f)
    page = f.response.content.decode()
    assert 'role="alertdialog"' in page and 'showModal()' in page
    assert '보안팀에 문의하세요' in page and '에러 코드' in page
    assert 'private-' not in page and '/auth/unknown' not in page and '{{' not in page
    assert f.response.headers['Cache-Control'] == 'no-store'
    assert f.response.headers['Referrer-Policy'] == 'no-referrer'
    nonce = page.split('<script nonce="')[1].split('"')[0]
    assert f"script-src 'nonce-{nonce}'" in f.response.headers['Content-Security-Policy']
    assert 'private-' not in (addon.state/'proxy-events.jsonl').read_text()


def test_warning_fallback_never_overrides_fetch_or_injects_error_text(addon):
    f = flow()
    f.request.headers = {'accept':'text/html,application/xhtml+xml'}
    addon.stop(f, '<img src=x>', 503, action='BLOCK')
    assert f.response.status_code == 503 and b'data-action="BLOCK"' in f.response.content
    assert b'<img' not in f.response.content and b'request_denied' in f.response.content
    api = dispatch(addon, 'GET', '/auth/unknown', accept='text/html')
    assert_held(api)
    assert json.loads(api.response.content)['reason_code'] == 'login_route_unrecognized'


def test_google_button_then_login_form_without_analysis(addon):
    for method, path, body, headers in [
        ('GET', GOOGLE_ENTRY, b'', GOOGLE_CLICK),
        ('GET', '/api/auth/providers', b'', {}),
        ('GET', '/api/auth/csrf', b'', {}),
        ('POST', GOOGLE_SIGNIN, BODY, LOGIN_FORM),
    ]:
        f = dispatch(addon, method, path, body, **headers)
        assert f.response is None and f.request.path == path
        f.response = SimpleNamespace(status_code=200)
        addon.response(f)
    log = (addon.state / 'route-diagnostics.jsonl').read_text()
    assert [json.loads(row)['category'] for row in log.splitlines()] == [
        'login_social', 'login_control', 'login_control', 'login_start']
    assert not (addon.state / 'proxy-events.jsonl').exists()
    assert all(x not in log for x in ('exampleToken', 'csrfToken', 'google-oauth2', '12345678-', '87654321-'))


@pytest.mark.parametrize('path,body,headers', [
    (GOOGLE_SIGNIN + '&messages=private', BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN + '&%63onnection=google-oauth2', BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('google-oauth2', 'private'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('12345678-', 'invalid-'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('prompt=login', 'prompt=private'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('login_or_signup', 'other'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('=true', '=text'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('openai?', 'auth0?'), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.rsplit('&', 1)[0], BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN + '&ext-oai-did=' + CHAT, BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN + '&callback_path=%2F', BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN.replace('prompt=login&', ''), BODY, LOGIN_FORM),
    (GOOGLE_SIGNIN, BODY + b'&prompt=private', LOGIN_FORM),
    (GOOGLE_SIGNIN, BODY.replace(b'chatgpt.com', b'example.org'), LOGIN_FORM),
    (GOOGLE_SIGNIN, BODY, {**LOGIN_FORM, 'origin':'https://example.org'}),
    (GOOGLE_SIGNIN, BODY, {**LOGIN_FORM, 'sec-fetch-site':'cross-site'}),
    (GOOGLE_SIGNIN, BODY, {**LOGIN_FORM, 'content-type':'application/json'}),
])
def test_google_form_rejects_unverified_input(addon, path, body, headers):
    f = dispatch(addon, 'POST', path, body, **headers)
    assert f.response.status_code == 403
    assert json.loads(f.response.content)['action'] == 'HOLD'
    assert 'private' not in (addon.state / 'route-diagnostics.jsonl').read_text()


def test_login_diagnostics_only_keep_stage_and_result(addon):
    for path in (CALLBACK, CALLBACK + '&secret_option=private'):
        f = dispatch(addon, 'GET', path, **DOCUMENT)
        if f.response is None:
            f.response = SimpleNamespace(status_code=403)
            addon.response(f)
    events = (addon.state / 'route-diagnostics.jsonl').read_text()
    assert not any(field in events for field in ('code=', 'exampleCode', 'exampleState', 'secret_option', 'private'))
    rows = [json.loads(line) for line in events.splitlines()]
    assert [r['outcome'] for r in rows] == ['UPSTREAM_RESPONDED', 'NOT_FORWARDED']
    assert all(r['category'] == 'login_callback' and r['status'] == 403 for r in rows)


# Browser-generated cookie choices must never become a generic POST exception.
PRIVACY = '/unauth-mweb/privacy'
CHOICE = (b'action=accept&returnTo=%2F&oai-session-id=65db7372-182a-42de-83a1-cba956c733ab'
          b'&chat_cookie_banner=1&consent_response=1')


@pytest.mark.parametrize('body', [CHOICE, CHOICE.replace(b'accept', b'reject').replace(b'=1', b'=0')])
def test_cookie_consent_forwards_actual_choice_without_decision(addon, body):
    f = dispatch(addon, 'POST', PRIVACY, body, **LOGIN_FORM)
    assert f.response is None and 'n2sf_browser_event' not in f.metadata
    assert not (addon.state/'proxy-events.jsonl').exists()
    f.response = SimpleNamespace(status_code=200)
    addon.response(f)
    log = (addon.state/'route-diagnostics.jsonl').read_text()
    record = json.loads(log)
    assert (record['category'], record['outcome'], record['status']) == ('cookie_consent', 'UPSTREAM_RESPONDED', 200)
    assert all(k not in log for k in ('accept', 'reject', 'consent_response', '65db7372', 'oai-session-id'))


@pytest.mark.parametrize('body', [
    b'', b'prompt=private', CHOICE + b'&prompt=private', CHOICE + b'&action=accept',
    CHOICE + b'&%61ction=reject', CHOICE.replace(b'accept', b'private'),
    CHOICE.replace(b'%2F', b'%2F%2Fexample.org'), CHOICE.replace(b'%2F', b'%2F%3Fq%3Dprivate'),
    CHOICE.replace(b'65db7372', b'not-a-valid-id'), CHOICE.replace(b'banner=1', b'banner=yes'),
    CHOICE.replace(b'response=1', b'response=123'), CHOICE.replace(b'%2F', b'%ZZ'),
    CHOICE.replace(b'accept', b'\xff'), CHOICE.rsplit(b'&',1)[0], CHOICE + b'a'*520
])
def test_cookie_consent_rejects_extra_fields_and_free_text(addon, body):
    f = dispatch(addon, 'POST', PRIVACY, body, **LOGIN_FORM)
    assert f.response.status_code in (403, 413)
    assert json.loads(f.response.content)['action'] == 'HOLD'
    assert 'private' not in (addon.state/'route-diagnostics.jsonl').read_text()


@pytest.mark.parametrize('method,path,headers', [
    ('POST', PRIVACY + '?source=private', LOGIN_FORM),
    ('POST', PRIVACY + '/other', LOGIN_FORM),
    ('POST', '/backend-api/privacy', LOGIN_FORM),
    ('PUT', PRIVACY, LOGIN_FORM),
    ('PATCH', PRIVACY, LOGIN_FORM),
    ('POST', PRIVACY, {**LOGIN_FORM, 'origin':'https://example.org'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'sec-fetch-site':'cross-site'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'sec-fetch-dest':'document'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'sec-fetch-mode':'navigate'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'x-http-method-override':'POST'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'content-encoding':'gzip'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'content-type':'text/plain'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'content-type':'application/json'}),
    ('POST', PRIVACY, {**LOGIN_FORM, 'content-type':'application/x-www-form-urlencoded; charset=UTF-7'}),
])
def test_cookie_consent_rejects_unverified_request(addon, method, path, headers):
    f = dispatch(addon, method, path, CHOICE, **headers)
    assert f.response.status_code == 403 and json.loads(f.response.content)['action'] == 'HOLD'


def test_cookie_consent_cannot_be_used_for_upload(addon):
    f = dispatch(addon, 'POST', PRIVACY, b'upload', **{**LOGIN_FORM, 'content-type':'multipart/form-data'})
    assert json.loads(f.response.content)['action'] == 'BLOCK'


def test_cookie_consent_diagnostics_omit_values(addon):
    f = dispatch(addon, 'POST', PRIVACY+'?secret=private', b'prompt=private',
                 **{**LOGIN_FORM, 'cookie':'profile=private'})
    assert f.response.status_code == 403
    route = (addon.state/'route-diagnostics.jsonl').read_text()
    audit = (addon.state/'proxy-events.jsonl').read_text()
    assert 'private' not in route+audit and 'secret' not in route+audit
    assert json.loads(route)['category'] == 'cookie_consent'
    assert json.loads(audit)['stage'] == 'consent'
