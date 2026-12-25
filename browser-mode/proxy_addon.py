"""Explicit loopback proxy: no transparent mode, no body streaming before decision."""
import asyncio
import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from zoneinfo import available_timezones

import httpx
from mitmproxy import http
from contracts import DecisionRequest, DecisionResponse
from provider import CONFIG, HOSTS, MAX_BYTES, message_media, parse_submission, parse_modern_inspection, unique, no_constant
import auth_routes
import web_routes
from response_store import save_response
from response_text import ChatGPTReply
from session_guard import active_lease
from web_routes import MODERN_PROMPT_PATH, PROMPT_PATH
from pilot_contract import (enabled as pilot_enabled, PREPARE as PILOT_PREPARE, RELEASE_DETAILS,
    SENTINEL_PREPARE, session_control_enabled, validate_session_control, integration_enabled, mock_enabled, epoch)


_WARNING = Path(__file__).with_name('blocked.html').read_text(encoding='utf-8')


def _document_navigation(req):
    if req.method not in ('GET', 'POST'):
        return False
    mode = req.headers.get('sec-fetch-mode')
    dest = req.headers.get('sec-fetch-dest')
    if mode is not None or dest is not None:
        return mode == 'navigate' and dest == 'document'
    return any(part.split(';', 1)[0].strip().lower() == 'text/html'
               for part in req.headers.get('accept', '').split(','))


def _warning_response(status, action, reason):
    # Never interpolate request URLs, credentials, upstream errors or prompt text.
    code = reason if re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', reason) else 'request_denied'
    nonce = secrets.token_urlsafe(24)
    page = (_WARNING.replace('{{code}}', code).replace('{{nonce}}', nonce)
            .replace('{{action}}', 'BLOCK' if action == 'BLOCK' else 'HOLD'))
    return http.Response.make(status, page.encode('utf-8'), {
        'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': (
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; "
            f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
        ),
    })


# Redaction labels for optional diagnostics only. These never authorize a request.
_PAGE_ROUTES = {
    '/': 'page', '/backend-api/me': 'profile',
    '/backend-api/profiles/me': 'profile', '/backend-api/profiles/me/page': 'profile',
    '/backend-api/models': 'models', '/backend-api/conversations': 'history',
    '/backend-api/accounts/check': 'account', '/backend-api/accounts': 'account',
    PROMPT_PATH: 'conversation', MODERN_PROMPT_PATH: 'conversation',
    PILOT_PREPARE: 'prepare', SENTINEL_PREPARE: 'session',
    '/backend-api': 'other_api', '/api': 'other_api', '/c': 'history',
    '/cdn': 'assets', '/assets': 'assets', '/_next/static': 'assets',
    '/unauth-mweb': 'assets', '/favicon.ico': 'assets', '/robots.txt': 'assets',
}
_QUERY_NAMES = {'timezone_offset_min', 'offset', 'limit', 'cursor', 'order', 'is_archived',
                'is_starred', '__codex_import_retry'}


# These coarse feature labels are used for diagnostics, never for authorization.
_FEATURES = {
    'dots': {'dot', 'dots'},
    'projects': {'project', 'projects', 'gizmo', 'gizmos', 'folders'},
    'plugins': {'plugin', 'plugins', 'apps', 'app', 'connectors', 'connector', 'mcp', 'tools', 'integrations'},
    'history': {'conversation', 'conversations', 'history', 'sidebar'},
    'preferences': {'settings', 'preferences', 'models', 'bootstrap', 'features'},
    'workspace': {'workspace', 'workspaces', 'spaces', 'library'},
    'assistant': {'assistant', 'assistants', 'agent', 'agents', 'companion', 'codex', 'tasks'},
    'telemetry': {'telemetry', 'events', 'analytics', 'statsig', 'metrics', 'beacon', 'logs'},
}


def _feature(base):
    parts = set(base.lower().replace('-', '/').replace('_', '/').split('/'))
    return next((label for label, tokens in _FEATURES.items() if parts & tokens), None)


def _option_type(value):
    """Fixed labels only. A rejected option may itself contain user input."""
    if not value:
        return 'empty'
    if value in ('true', 'false'):
        return 'boolean'
    if value.isascii() and value.isdigit():
        return 'number'
    if web_routes.modern_uuid(value):
        return 'uuid'
    if value.isascii() and value.isalpha():
        return 'word'
    if value.startswith(('[', '%5B', '%5b', '{', '%7B', '%7b')):
        return 'structured'
    if '%' in value:
        return 'encoded'
    return 'other'


def _denied_option(field):
    key, _, value = field.partition('=')
    label = web_routes.option_role(key)
    shape = _option_type(value)
    if shape == 'number':
        if value == '0':
            shape = 'zero'
        elif len(value) <= 3:
            shape = 'small_number' if int(value) <= 100 else 'large_page'
        else:
            shape = 'long_number'
    elif shape == 'other' and re.fullmatch(r'[a-zA-Z]+(?:[_-][a-zA-Z]+){1,4}', value):
        shape = 'compound_label'
    elif shape == 'other' and re.fullmatch(r'[a-zA-Z0-9._-]{1,64}', value):
        shape = 'code'
    if shape == 'word' and value.islower():
        shape = 'lower_word'
    return label + '/' + shape


def route_details(method, path, result):
    """Describe a request without copying user-controlled path segments or query values."""
    base, sep, query = path.partition('?')
    control = auth_routes.category(base)
    if control:
        # Never include authentication values, option names or callback URLs in diagnostics.
        return {'method':method if method in ('GET', 'HEAD', 'POST') else 'OTHER',
                'category':control, 'path_shape':'/<consent>' if control == 'cookie_consent' else '/<authentication>',
                'policy':result.kind}
    shape, group = '/<other>', 'other'
    if base in _PAGE_ROUTES:
        shape, group = base, _PAGE_ROUTES[base]
    elif base.startswith('/backend-api/accounts/check/'):
        shape, group = '/backend-api/accounts/check/<version>', 'account'
    else:
        for prefix, name in _PAGE_ROUTES.items():
            if prefix != '/' and base.startswith(prefix + '/'):
                shape = prefix + '/<segment>'
                group = name
                if method in ('GET', 'HEAD') and prefix in (PROMPT_PATH, MODERN_PROMPT_PATH):
                    group = 'history'
                break
    fields, types = [], []
    if sep:
        for field in query.split('&', 8)[:8]:
            key, _, value = field.partition('=')
            known = key in _QUERY_NAMES or (base == '/backend-api/models' and key in ('include_icons', 'iim', 'is_gizmo'))
            fields.append(key if known else '<other>')
            if method in ('GET', 'HEAD'):
                types.append(_option_type(value))
    policy = result.kind
    issue = result.query_issue
    base_policy = 'read' if issue else policy
    if method in ('GET', 'HEAD') and base.rstrip('/').endswith('/messages'):
        group = 'message_list'
    elif policy == 'read' and group in ('other_api', 'other'):
        group = 'screen'
    return {
        'method':method if method in ('GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS') else 'OTHER',
        'category':group, 'path_shape':shape, 'has_query':bool(sep), 'query_fields':fields,
        'query_types':types, 'query_issue':issue, 'feature':_feature(base),
        'option_groups':[_denied_option(f) for f in query[:2048].split('&')[:12]] if issue else [],
        'read_issue':result.read_issue, 'path_only_policy':base_policy, 'policy':policy,
        'tilde_reference':method in ('GET', 'HEAD') and '~' in base,
    }


def json_transfer(req):
    return (req.method in ('POST', 'PUT', 'PATCH') and
            req.headers.get('content-type', '').partition(';')[0].strip().lower() == 'application/json')


def _chat_origin(req):
    headers = req.headers
    return (headers.get('origin') == 'https://chatgpt.com'
            and headers.get('sec-fetch-site') == 'same-origin'
            and headers.get('sec-fetch-mode') in ('cors', 'same-origin')
            and headers.get('sec-fetch-dest') == 'empty'
            and not any(name in headers for name in web_routes._OVERRIDE))


_PROFILE_SOURCES = {'/backend-api/me', '/backend-api/profiles/me', '/backend-api/profiles/me/page'}
_PROFILE_IMAGE = re.compile(
    rb'(?<!\\)"(?i:[a-z_]{0,20}(?:avatar|picture|photo|image)[a-z_]{0,20}|url)"\s*:\s*'
    rb'"(?:https://chatgpt\.com)?(/backend-api/estuary/public_content/enc/eyJ[A-Za-z0-9_-]{397,477}={0,2})"')
_PROFILE_ALIAS = re.compile(
    rb'(?<!\\)"(?:profile_id|id|user_id|handle|username|profile_handle|slug|profile_slug|user_handle)"'
    rb'\s*:\s*"([A-Za-z0-9_.-]{2,80})"')


_TIMEZONES = available_timezones()
_INIT_PATH = '/backend-api/conversation/init'
_INIT_FIELDS = {'conversation_id', 'conversation_origin', 'model_selection', 'gizmo_id',
                'requested_default_model', 'system_hints', 'timezone', 'timezone_offset_min'}
_INIT_SELECTION = {'picker', 'group_id', 'model', 'thinking_effort', 'service_tier'}
_MODEL_CODE = re.compile(r'(?:(?:chat)?gpt-|o)[0-9][a-z0-9.-]{0,44}|auto|default')
_INIT_LABEL = re.compile(r'[A-Za-z]{1,24}')


def _chat_init(req):
    return (req.host == 'chatgpt.com' and req.method == 'POST' and req.path == _INIT_PATH
            and _chat_origin(req) and json_transfer(req) and 'transfer-encoding' not in req.headers)


def _chat_init_issue(raw):
    # Only fixed reason codes go to browser-log. Never log IDs, settings or unknown fields.
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 2048:
        return 'init_size'
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    except (ValueError, RecursionError):
        return 'init_json'
    if type(data) is not dict or data.keys() != _INIT_FIELDS:
        return 'init_fields'
    if data['gizmo_id'] is not None:
        return 'init_gizmo'
    if data['system_hints'] is not None:
        return 'init_system_hints'
    if (type(data['timezone_offset_min']) is not int or abs(data['timezone_offset_min']) > 840
            or not isinstance(data['timezone'], str) or data['timezone'] not in _TIMEZONES):
        return 'init_timezone'
    model = data['model_selection']
    if type(model) is not dict or model.keys() != _INIT_SELECTION:
        return 'init_selection_fields'
    if model['thinking_effort'] not in ('minimal', 'low', 'medium', 'standard', 'high', 'xhigh', 'extended'):
        return 'init_thinking_effort'
    if model['service_tier'] not in ('default', 'standard', 'priority', 'auto', 'fast'):
        return 'init_service_tier'
    chat, default = data['conversation_id'], data['requested_default_model']
    if not ((web_routes.modern_uuid(chat) and default is None)
            or (chat is None and isinstance(default, str) and _MODEL_CODE.fullmatch(default))):
        return 'init_conversation'
    if not isinstance(data['conversation_origin'], str) or not _INIT_LABEL.fullmatch(data['conversation_origin']):
        return 'init_origin'
    if model['picker'] not in ('web', 'merged'):
        return 'init_picker'
    if not isinstance(model['model'], str) or not _MODEL_CODE.fullmatch(model['model']):
        return 'init_model'
    # The merged picker sends a group label, not a second model identifier.
    if not isinstance(model['group_id'], str) or not _INIT_LABEL.fullmatch(model['group_id']):
        return 'init_group_id'
    return None


def _single_chat_update(req):
    prefix = PROMPT_PATH + '/'
    return (req.method == 'PATCH' and req.path.startswith(prefix)
            and web_routes.modern_uuid(req.path[len(prefix):])
            and _chat_origin(req) and json_transfer(req))


def _single_chat_delete(req):
    if req.method != 'DELETE' or not _chat_origin(req):
        return False
    path, _, query = req.path.partition('?')
    prefix = PROMPT_PATH + '/id/'
    return (path.startswith(prefix)
            and web_routes.modern_uuid(path[len(prefix):])
            and query in ('delete_generated_artifacts=true&delete_uploaded_artifacts=true',
                          'delete_uploaded_artifacts=true&delete_generated_artifacts=true')
            and req.headers.get('content-length', '0') == '0'
            and 'transfer-encoding' not in req.headers)


class _ResponseStream:
    def __init__(self, event, capture):
        self.event = event
        self.tail = b'\n\n'
        self.reply = ChatGPTReply() if capture else None

    def __call__(self, chunk):
        # A browser can close the connection after consuming the last complete SSE event.
        if chunk and not self.event.get('stream_complete'):
            data = self.tail + chunk
            if re.search(rb'\r?\n\r?\ndata: ?\[DONE\]\r?\n\r?\n', data):
                self.event['stream_complete'] = True
                self.tail = b''
            else:
                self.tail = data[-20:]
            if self.reply is not None:
                self.reply.feed(chunk)
        return chunk


def _capture_reply(event, response):
    return (event.get('stage') == 'conversation' and event.get('destination') == 'chatgpt.com'
            and event.get('action') in ('ALLOW', 'MASK') and response.status_code == 200
            and response.headers.get('content-encoding', 'identity').lower() == 'identity')


class BrowserProxy:
    def __init__(self):
        self.state = Path(os.environ['N2SF_BROWSER_STATE'])
        self.token = (self.state / 'engine.token').read_text().strip()
        self.url = f"http://127.0.0.1:{CONFIG['decision_port']}/decisions"
        self.timeout = 240
        self.protected = os.environ.get('N2SF_SESSION_PROTECTED') == '1'
        self.route_logging = os.environ.get('N2SF_ROUTE_DIAGNOSTICS') == '1'
        self.profile_images = {}
        self.profile_aliases = {}
        if self.route_logging:
            self.write_route({'outcome':'STARTED'})

    @staticmethod
    def _profile_key(flow, path):
        client = getattr(flow, 'client_conn', None)
        channel = getattr(client, '_n2sf_channel', None) or str(id(client))
        return hashlib.sha256(channel.encode('ascii') + b'\0' + path).digest()

    def remember_profile_references(self, flow):
        req, response = flow.request, flow.response
        source = req.path.partition('?')[0]
        if (req.method != 'GET' or (source not in _PROFILE_SOURCES and not flow.metadata.get('n2sf_profile_page'))
                or response.status_code != 200 or not self.permitted(flow)):
            return
        details = flow.metadata.get('n2sf_route_details', {})
        if getattr(response, 'headers', {}).get('content-type', '').partition(';')[0].lower() != 'application/json':
            details['photo_reference'] = 'not_json'
            return
        try:
            body = response.content
        except ValueError:
            details['photo_reference'] = 'decode_failed'
            return
        if not body or len(body) > 512 * 1024:
            details['photo_reference'] = 'size'
            return
        # Keep only short-lived fingerprints of references issued on this channel.
        now = time.monotonic()
        self.profile_images = {k:v for k,v in self.profile_images.items() if v > now}
        if source == '/backend-api/profiles/me':
            self.profile_aliases = {}
            for match in _PROFILE_ALIAS.finditer(body):
                self.profile_aliases[self._profile_key(flow, match[1])] = now + 90
                if len(self.profile_aliases) == 16:
                    break
        details['photo_reference'] = ('unrecognized' if b'/estuary/public_content/' in body else 'absent')
        for match in _PROFILE_IMAGE.finditer(body):
            if len(self.profile_images) >= 16:
                details['photo_reference'] = 'limit'
                break
            self.profile_images[self._profile_key(flow, match[1])] = now + 90
            details['photo_reference'] = 'registered'

    def is_profile_page(self, flow):
        req = flow.request
        path, _, query = req.path.partition('?')
        if (req.method != 'GET' or req.headers.get('sec-fetch-site') != 'same-origin'
                or req.headers.get('sec-fetch-mode') != 'cors' or req.headers.get('sec-fetch-dest') != 'empty'):
            return False
        # "search" in this switch controls visibility, not a search term.
        fields = {'include_search_visibility', 'metadata_only'}
        if path != '/backend-api/profiles/me/page':
            ref = re.fullmatch(r'/backend-api/profiles/([A-Za-z0-9_.-]{2,80})/page', path)
            if not ref or self.profile_aliases.get(self._profile_key(flow, ref[1].encode()), 0) <= time.monotonic():
                return False
            fields.add('personal')
        options = [p.partition('=') for p in query.split('&', 3)]
        return (len(options) == len(fields) and {key for key, _, _ in options} == fields
                and all(sep and value in ('true', 'false') for _, sep, value in options))

    def is_profile_image(self, flow):
        req = flow.request
        return (req.method == 'GET' and req.path.startswith('/backend-api/estuary/public_content/enc/')
                and req.headers.get('sec-fetch-site') == 'same-origin'
                and req.headers.get('sec-fetch-mode') == 'cors'
                and req.headers.get('sec-fetch-dest') == 'empty'
                and req.headers.get('content-length', '0') == '0'
                and 'transfer-encoding' not in req.headers
                and self.profile_images.get(self._profile_key(flow, req.path.encode()), 0) > time.monotonic())

    def write_route(self, entry):
        path = self.state / 'route-diagnostics.jsonl'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as out:
            out.write(json.dumps({'timestamp':datetime.now(timezone.utc).isoformat(), **entry})+'\n')

    def finish_route(self, flow, outcome, status=None, reason=None):
        details = flow.metadata.pop('n2sf_route_details', None)
        if details is None:
            return
        try:
            self.write_route(dict(details, outcome=outcome, status=status, reason_code=reason))
        except OSError:
            self.record(stage='other', outcome='DIAGNOSTIC_ERROR', reason_code='route_log_unavailable')

    @staticmethod
    def target(request):
        return request.host in HOSTS and request.port == 443

    def http_connect(self, flow):
        if not self.target(flow.request):
            self.stop(flow, 'destination_denied', 403)
            return
        if self.protected:
            channel = flow.request.headers.pop('X-N2SF-Channel', '')
            if not channel or channel != active_lease(self.state):
                self.stop(flow, 'protection_required')
                return
            # The connection outlives a script reload. Only a verified CONNECT can bind it.
            flow.client_conn._n2sf_channel = channel

    def client_disconnected(self, client):
        if hasattr(client, '_n2sf_channel'):
            del client._n2sf_channel

    def channel_valid(self, client):
        channel = getattr(client, '_n2sf_channel', None)
        return bool(channel and channel == active_lease(self.state))

    def permitted(self, flow):
        return not self.protected or self.channel_valid(flow.client_conn)

    def server_connect(self, data):
        if self.protected and not self.channel_valid(data.client):
            data.server.error = 'n2sf_protection_required'
        elif data.server.address not in {(host,443) for host in HOSTS}:
            data.server.error = 'n2sf_destination_denied'

    def session_control(self, req):
        if os.environ.get('N2SF_BROWSER_INTEGRATED')=='1' and not (integration_enabled(self.state) or mock_enabled(self.state)): return False
        return (req.method == 'POST' and req.path == SENTINEL_PREPARE
                and session_control_enabled(self.state))

    def forward_session_control(self, flow, rid):
        req = flow.request
        try:
            if req.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                raise ValueError('content_type')
            validate_session_control(req.raw_content)
            if not session_control_enabled(self.state):
                raise ValueError('disabled')
            event = dict(request_id=rid, destination=req.host, action='ALLOW', reason_code='pilot_opaque_session_control', stage='session')
            if not self.record(**event, outcome='RELEASE_AUTHORIZED'):
                self.stop(flow, 'audit_unavailable', 503, rid)
                return
            # No fake response, token generation, mutation, or authentication bypass.
            flow.metadata['n2sf_browser_event'] = event
        except (ValueError, TypeError, UnicodeError, RecursionError):
            self.schema_diagnostic(req, 'sentinel_prepare', 'session_control_shape_unverified')
            self.stop(flow, 'session_control_shape_unverified', 403, rid)

    async def pilot_release(self, flow, rid, phase):
        req = flow.request
        reason = 'pilot_request_unverified'
        detail = None
        release_action = None
        generation=epoch(self.state)
        integrated=integration_enabled(self.state)
        try:
            if req.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                raise ValueError('content_type')
            if not isinstance(req.raw_content, bytes) or not 0 < len(req.raw_content) <= MAX_BYTES:
                raise ValueError('body_size')
            headers = {'Content-Type':'application/json','X-N2SF-Proxy-Token':self.token,'X-N2SF-Pilot-Phase':phase}
            if self.protected:
                headers['X-N2SF-Channel'] = flow.client_conn._n2sf_channel
            async with httpx.AsyncClient(timeout=8, trust_env=False, follow_redirects=False) as client:
                result = await client.post(self.url.rsplit('/',1)[0]+'/ui-release', content=req.raw_content,
                    headers=headers)
            payload=result.json()
            candidate = payload.get('reason_code')
            if candidate in ('pilot_no_grant','pilot_request_unverified'):
                reason = candidate
                if isinstance(payload.get('detail_code'), str) and payload['detail_code'] in RELEASE_DETAILS:
                    detail = payload['detail_code']
            allowed = ('pilot_prepare_authorized',) if phase == 'prepare' else ('pilot_allow_authorized','pilot_mask_authorized')
            if result.status_code != 200 or candidate not in allowed:
                raise ValueError('not_authorized')
            action = 'MASK' if candidate == 'pilot_mask_authorized' else 'ALLOW'
            if phase=='conversation' and integrated:
                from uuid import UUID
                linked=payload.get('request_id')
                if not isinstance(linked,str) or str(UUID(linked))!=linked: raise ValueError('decision_id_missing')
                rid=linked
                release_action = action
            # The engine has consumed the grant, but the proxy must still be authorized.
            if not self.permitted(flow):
                self.stop(flow, 'protection_lost', 403, rid, stage=phase, release_action=release_action)
                return
            if generation is None or epoch(self.state)!=generation or integrated!=integration_enabled(self.state):
                reason = 'integration_mode_changed'
                raise ValueError('not_authorized')
            event = {'request_id':rid,'destination':req.host,'action':action,'reason_code':candidate,'stage':phase}
            if not self.record(**event,outcome='RELEASE_AUTHORIZED'):
                reason = 'audit_unavailable'
                raise ValueError('audit')
            if phase == 'conversation' and integrated:
                # Observe plain SSE frames without buffering or rewriting the browser's response.
                req.headers['accept-encoding'] = 'identity'
            flow.metadata['n2sf_browser_event'] = event
            return
        except httpx.RequestError:
            self.stop(flow,'release_service_unavailable',503,rid)
        except Exception:
            self.schema_diagnostic(req,phase,detail or reason)
            self.stop(flow,reason,403,rid,detail=detail,stage=phase,release_action=release_action)

    def schema_diagnostic(self, req, phase, reason):
        shape_failure = phase in ('prepare', 'conversation') and reason in (
            'pilot_prepare_shape', 'unsupported_modern_shape')
        if not (self.route_logging and shape_failure) and not (self.state / 'route-diagnostics.enabled').is_file():
            return
        try:
            def shape(value, depth=0):
                if depth >= 5:
                    return type(value).__name__
                if isinstance(value, dict):
                    return {(k if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', k) else '<redacted-key>'): shape(v, depth+1)
                            for k, v in list(value.items())[:80]}
                if isinstance(value, list):
                    return {'type': 'list', 'length': len(value), 'items': [shape(v, depth+1) for v in value[:3]]}
                return type(value).__name__
            raw = req.raw_content
            entry = {'timestamp': datetime.now(timezone.utc).isoformat(), 'phase': phase, 'reason': reason, 'body_bytes': len(raw or b'')}
            if isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES:
                try:
                    # N2SF identifier shapes v1
                    parsed = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
                    entry['schema'] = shape(parsed)
                    if phase in ('prepare', 'conversation') and isinstance(parsed, dict):
                        uuid_pattern = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
                        missing = object()
                        def id_shape(value):
                            if value is missing: return 'MISSING'
                            if value is None: return 'NULL'
                            if not isinstance(value, str): return type(value).__name__
                            if uuid_pattern.fullmatch(value): return 'UUID'
                            if value == 'client-created-root': return 'CLIENT_CREATED_ROOT'
                            prefix = 'local-chatgpt:'
                            if value.startswith(prefix):
                                return 'local-chatgpt:UUID' if uuid_pattern.fullmatch(value[len(prefix):]) else 'local-chatgpt:OTHER'
                            return 'OTHER(length=' + str(len(value)) + ')'
                        messages = parsed.get('messages')
                        first = messages[0] if isinstance(messages, list) and messages and isinstance(messages[0], dict) else {}
                        entry['identifier_shapes'] = {k: id_shape(parsed.get(k, missing)) for k in ('parent_message_id', 'conversation_id')}
                        entry['identifier_shapes']['message_id'] = id_shape(first.get('id', missing))
                except (ValueError, UnicodeError, RecursionError):
                    entry['schema'] = 'invalid_json'
            fd = os.open(self.state / 'conversation-schema.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as out:
                out.write(json.dumps(entry) + '\n')
        except Exception:
            pass

    def block_upload(self, flow, kind):
        if 'n2sf_route_details' in flow.metadata:
            flow.metadata['n2sf_route_details'].update(policy=kind, category=kind)
        self.stop(flow, kind + '_upload_blocked', action='BLOCK', stage=kind)

    def requestheaders(self, flow):
        req = flow.request
        req.stream = False
        if not self.permitted(flow):
            self.stop(flow, 'protection_required')
            return
        if req.scheme != 'https' or not self.target(req):
            self.stop(flow, 'destination_denied', 403)
            return
        result = web_routes.prefilter(req.method, req.path, req.headers)
        if result.query_issue == 'input_field' and self.is_profile_page(flow):
            result = web_routes.FilterResult('read')
            flow.metadata['n2sf_profile_page'] = True
        elif result.read_issue == 'invalid_path' and self.is_profile_image(flow):
            result = web_routes.FilterResult('read')
            flow.metadata['n2sf_profile_image'] = True
        elif result.kind == 'deny' and _chat_init(req):
            result = web_routes.FilterResult('chat_init')
        elif result.kind == 'deny' and _single_chat_update(req):
            result = web_routes.FilterResult('chat_update')
        elif result.kind == 'deny' and _single_chat_delete(req):
            result = web_routes.FilterResult('chat_delete')
        if self.route_logging or (self.state/'route-diagnostics.enabled').is_file():
            flow.metadata['n2sf_route_details'] = route_details(req.method, req.path, result)
            details = flow.metadata['n2sf_route_details']
            if flow.metadata.get('n2sf_profile_page'):
                details.update(category='profile', path_shape='/<profile-page>')
            elif req.method == 'GET' and req.path.startswith('/backend-api/estuary/public_content/enc/'):
                details.update(category='profile', path_shape='/<profile-image>',
                               same_origin=req.headers.get('sec-fetch-site') == 'same-origin',
                               cors=req.headers.get('sec-fetch-mode') == 'cors',
                               empty_dest=req.headers.get('sec-fetch-dest') == 'empty',
                               registered=self.profile_images.get(self._profile_key(flow, req.path.encode()), 0) > time.monotonic())
            elif req.method == 'GET' and result.kind == 'deny' and req.path.startswith('/backend-api/profiles/'):
                details.update(category='profile', path_shape='/<profile-options>')
        length = req.headers.get('content-length')
        form_limit = auth_routes.MAX_CONSENT if result.kind == 'consent' else auth_routes.MAX_FORM
        if result.kind in ('file', 'audio'):
            self.block_upload(flow, result.kind)
        elif req.headers.get('upgrade') or req.headers.get('content-encoding','identity').lower() != 'identity':
            self.stop(flow, 'unsupported_transport', 403)
        elif result.kind in ('auth', 'consent') and length is not None and (
                not length.isascii() or not length.isdigit() or len(length) > 5 or int(length) > form_limit):
            self.stop(flow, result.kind + '_form_size', 413, stage=result.kind)
        elif length is not None and (len(length) > 10 or not length.isascii() or not length.isdigit() or int(length) > MAX_BYTES):
            self.stop(flow, 'body_too_large', 413)
        elif result.kind == 'deny' and not (length and int(length) and json_transfer(req)):
            self.stop(flow, 'unsupported_route', 403)
        else:
            # Buffer through the body hook. A denied JSON write can still be identified as an upload.
            flow.metadata['n2sf_prefilter'] = result.kind

    def record(self, **entry):
        try:
            with (self.state / 'proxy-events.jsonl').open('a', encoding='utf-8') as out:
                out.write(json.dumps({'timestamp':datetime.now(timezone.utc).isoformat(), **entry})+'\n')
        except OSError:
            # Audit write failure must prevent release; response/error hooks cannot undo release.
            return False
        return True

    def stop(self, flow, reason, status=403, rid=None, action='HOLD', *, detail=None, stage=None, release_action=None):
        req = flow.request
        control = auth_routes.category(req.path.partition('?')[0])
        if control and control.startswith('login_'):
            stage = stage or 'auth'
            if reason == 'unsupported_route':
                reason = 'login_route_unrecognized' if control == 'login_unknown' else control + '_unverified'
        elif control == 'cookie_consent':
            stage = stage or 'consent'
        rid = rid or uuid4().hex
        if _document_navigation(req):
            flow.response = _warning_response(status, action, reason)
        else:
            flow.response = http.Response.make(status, json.dumps({'request_id':rid,'action':action,'reason_code':reason}), {'Content-Type':'application/json','Cache-Control':'no-store'})
        self.finish_route(flow, 'NOT_FORWARDED', status, reason)
        # Keep local denials distinct from HTTP responses received upstream.
        if stage is None:
            stage = 'read' if req.method in ('GET', 'HEAD') else {
                PILOT_PREPARE:'prepare', MODERN_PROMPT_PATH:'conversation', PROMPT_PATH:'conversation',
                SENTINEL_PREPARE:'session'}.get(req.path.partition('?')[0], 'other')
        # Keep the linked decision in the audit log and the enforced HOLD in the browser response.
        self.record(request_id=rid, action=release_action or action, reason_code=reason, outcome='NOT_FORWARDED',
                    stage=stage, local_status=status, detail_code=detail,
                    **({'destination':req.host} if release_action else {}))

    async def evaluate(self, request):
        async with asyncio.timeout(self.timeout):
            async with httpx.AsyncClient(timeout=self.timeout, trust_env=False, follow_redirects=False) as client:
                result = await client.post(self.url, json=request.model_dump(exclude_none=True), headers={'X-N2SF-Proxy-Token':self.token})
                result.raise_for_status()
                decision = DecisionResponse.model_validate_json(result.content)
                if decision.action == 'MASK' and decision.masked_prompt == request.prompt:
                    raise ValueError('unchanged_mask')
                if decision.action != 'MASK' and decision.masked_prompt is not None:
                    raise ValueError('unexpected_mask')
                return decision

    async def request(self, flow):
        if flow.response is not None:
            return
        if not self.permitted(flow):
            self.stop(flow, 'protection_lost')
            return
        req = flow.request
        if not self.target(req) or req.scheme != 'https':
            self.stop(flow, 'destination_denied')
            return
        if 'n2sf_prefilter' not in flow.metadata:
            self.requestheaders(flow)
            if flow.response is not None:
                return
        kind = flow.metadata.pop('n2sf_prefilter')
        if kind == 'chat_init':
            issue = _chat_init_issue(req.raw_content) if _chat_init(req) else 'init_transport'
            if issue:
                self.stop(flow, 'chat_init_unverified', detail=issue)
            return
        if kind == 'consent':
            if req.method != 'POST' or req.path != auth_routes.CONSENT or not auth_routes.valid_consent(req.raw_content):
                self.stop(flow, 'consent_form_rejected', stage='consent')
            return
        if kind == 'auth':
            if req.method != 'POST' or not auth_routes.valid_form(req.raw_content):
                self.stop(flow, 'auth_form_rejected', stage='auth')
            return
        if kind == 'read':
            if req.method not in ('GET', 'HEAD') or req.raw_content != b'':
                self.stop(flow, 'unexpected_read_body')
            return
        if kind == 'chat_delete':
            if not _single_chat_delete(req) or req.raw_content != b'':
                self.stop(flow, 'chat_delete_unverified')
            return
        if kind == 'chat_update':
            # Only a single visibility change. No titles, extra data or bulk operations.
            body = req.raw_content
            if (not _single_chat_update(req) or not isinstance(body, bytes) or len(body) > 128
                    or not re.fullmatch(rb'[ \t\r\n]*\{[ \t\r\n]*"is_visible"[ \t\r\n]*:[ \t\r\n]*false[ \t\r\n]*\}[ \t\r\n]*', body)):
                self.stop(flow, 'chat_update_unverified')
            return

        if json_transfer(req):
            media = message_media(req.raw_content)
            if media:
                self.block_upload(flow, media)
                return
        rid = uuid4().hex
        if kind == 'session' and self.session_control(req):
            self.forward_session_control(flow, rid)
            return
        if (kind in ('prepare', 'inspect') and req.method == 'POST'
                and req.path in (PILOT_PREPARE, MODERN_PROMPT_PATH) and pilot_enabled(self.state)):
            await self.pilot_release(flow, rid, 'prepare' if kind == 'prepare' else 'conversation')
            return
        if kind in ('prepare', 'session') and (self.state / 'route-diagnostics.enabled').is_file():
            self.schema_diagnostic(req, 'sentinel_prepare' if kind == 'session' else 'prepare', 'prepare_schema_unverified')
            self.stop(flow, 'prepare_schema_unverified', 403, rid)
            return
        if kind != 'inspect':
            self.stop(flow, 'unsupported_route', rid=rid)
            return
        try:
            if integration_enabled(self.state) and req.path != MODERN_PROMPT_PATH:
                self.stop(flow,'integration_grant_required',403,rid); return
            if req.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                raise ValueError('unsupported_content_type')
            try:
                modern = req.path == MODERN_PROMPT_PATH
                submission = (parse_modern_inspection(req.raw_content) if modern
                              else parse_submission(req.raw_content))
            except (ValueError, UnicodeError, RecursionError) as exc:
                if modern:
                    known = {'invalid_body_size', 'invalid_body', 'unsupported_fields',
                             'invalid_identifier', 'unsupported_model', 'invalid_flag',
                             'invalid_timezone', 'unsupported_messages', 'unsupported_message',
                             'unsupported_content', 'unsupported_parts', 'duplicate_key', 'invalid_json_constant'}
                    reason = str(exc) if str(exc) in known else 'invalid_json_or_encoding'
                    self.schema_diagnostic(req, 'conversation', reason)
                raise
            decision = await self.evaluate(DecisionRequest(request_id=rid, destination=f'https://{req.host}', prompt=submission.prompt, conversation_id=submission.conversation_id))
            if not self.permitted(flow):
                self.stop(flow, 'protection_lost', rid=rid)
                return
            if decision.action in ('BLOCK','HOLD'):
                self.stop(flow, decision.reason_code, rid=rid, action=decision.action)
                return
            if modern or os.environ.get('N2SF_BROWSER_INTEGRATED')=='1':
                # Never release an envelope whose non-prompt fields and prepare
                # handshake have not been verified as a forwarding contract.
                self.stop(flow, 'modern_release_unverified', 403, rid)
                return
            if decision.action == 'MASK':
                req.content = submission.replacement(decision.masked_prompt)
            event = {'request_id':rid,'destination':req.host,'action':decision.action,'reason_code':decision.reason_code}
            if not self.record(**event, outcome='RELEASE_AUTHORIZED'):
                self.stop(flow, 'audit_unavailable', 503, rid)
                return
            flow.metadata['n2sf_browser_event'] = event
        except Exception:
            self.stop(flow, 'analysis_or_request_unverified', 503, rid)

    def responseheaders(self, flow):
        event = flow.metadata.get('n2sf_browser_event')
        if event:
            # Header receipt is not a completed SSE reply. Preserve both facts.
            self.record(**event, outcome='UPSTREAM_HEADERS', status=flow.response.status_code)
        headers = flow.response.headers
        if (not flow.metadata.get('n2sf_profile_image')
                and headers.get('content-type','').partition(';')[0].strip().lower() == 'text/event-stream'):
            flow.response.stream = True
            if (event and event.get('stage') == 'conversation' and flow.response.status_code == 200
                    and headers.get('content-encoding','identity').lower() == 'identity'):
                flow.response.stream = _ResponseStream(event, _capture_reply(event, flow.response))

    def finish_reply(self, flow, event):
        stream = getattr(flow.response, 'stream', None)
        if isinstance(stream, _ResponseStream):
            reply, stream.reply = stream.reply, None
            stream.tail = b''
            text = reply.text() if reply else None
        elif flow.response.headers.get('content-type','').partition(';')[0].strip().lower() == 'application/json':
            text = ChatGPTReply.from_json(getattr(flow.response, 'raw_content', None))
        else:
            text = None
        event['response_saved'] = bool(text) and save_response(self.state, event['request_id'], text)

    def response(self, flow):
        if flow.metadata.pop('n2sf_profile_image', False):
            mime = flow.response.headers.get('content-type','').partition(';')[0].lower()
            image = mime in ('image/jpeg', 'image/png', 'image/webp', 'image/gif', 'image/avif')
            flow.metadata.get('n2sf_route_details', {}).update(image_response=image, upstream_status=flow.response.status_code)
            if flow.response.status_code != 304 and (flow.response.status_code != 200 or not image):
                self.stop(flow, 'profile_image_unverified', 403)
                return
        else:
            self.remember_profile_references(flow)
        self.finish_route(flow, 'UPSTREAM_RESPONDED', flow.response.status_code)
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            if _capture_reply(event, flow.response):
                self.finish_reply(flow, event)
            self.record(**event, outcome='UPSTREAM_RESPONDED', status=flow.response.status_code)

    def error(self, flow):
        event = flow.metadata.get('n2sf_browser_event')
        if event and event.get('stream_complete') and flow.response is not None:
            event['transport_interrupted'] = True
            self.response(flow)
            return
        stream = getattr(flow.response, 'stream', None)
        if isinstance(stream, _ResponseStream):
            stream.reply, stream.tail = None, b''
        self.finish_route(flow, 'UPSTREAM_UNCONFIRMED')
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            self.record(**event, outcome='UPSTREAM_UNCONFIRMED')


addons = [BrowserProxy()]
