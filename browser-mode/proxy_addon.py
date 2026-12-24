"""Explicit loopback proxy: no transparent mode, no body streaming before decision."""
import asyncio
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from mitmproxy import http
from contracts import DecisionRequest, DecisionResponse
from provider import CONFIG, HOSTS, MAX_BYTES, message_media, parse_submission, parse_modern_inspection
import auth_routes
import web_routes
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


def _single_chat_update(req):
    prefix = PROMPT_PATH + '/'
    headers = req.headers
    return (req.method == 'PATCH' and req.path.startswith(prefix)
            and web_routes.modern_uuid(req.path[len(prefix):])
            and headers.get('origin') == 'https://chatgpt.com'
            and headers.get('sec-fetch-site') == 'same-origin'
            and headers.get('sec-fetch-mode') in ('cors', 'same-origin')
            and headers.get('sec-fetch-dest') == 'empty'
            and not any(name in headers for name in web_routes._OVERRIDE)
            and json_transfer(req))


def _watch_stream_end(event):
    # A browser can close the connection after consuming the last complete SSE event.
    tail = b'\n\n'
    def observe(chunk):
        nonlocal tail
        if chunk and not event.get('stream_complete'):
            data = tail + chunk
            if re.search(rb'\r?\n\r?\ndata: ?\[DONE\]\r?\n\r?\n', data):
                event['stream_complete'] = True
                tail = b''
            else:
                tail = data[-20:]
        return chunk
    return observe


class BrowserProxy:
    def __init__(self):
        self.state = Path(os.environ['N2SF_BROWSER_STATE'])
        self.token = (self.state / 'engine.token').read_text().strip()
        self.url = f"http://127.0.0.1:{CONFIG['decision_port']}/decisions"
        self.timeout = 240
        self.protected = os.environ.get('N2SF_SESSION_PROTECTED') == '1'
        self.route_logging = os.environ.get('N2SF_ROUTE_DIAGNOSTICS') == '1'
        if self.route_logging:
            self.write_route({'outcome':'STARTED'})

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
            from provider import unique, no_constant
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
        if result.kind == 'deny' and _single_chat_update(req):
            result = web_routes.FilterResult('chat_update')
        if self.route_logging or (self.state/'route-diagnostics.enabled').is_file():
            flow.metadata['n2sf_route_details'] = route_details(req.method, req.path, result)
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
        if headers.get('content-type','').partition(';')[0].strip().lower() == 'text/event-stream':
            flow.response.stream = True
            if (event and event.get('stage') == 'conversation' and flow.response.status_code == 200
                    and headers.get('content-encoding','identity').lower() == 'identity'):
                flow.response.stream = _watch_stream_end(event)

    def response(self, flow):
        self.finish_route(flow, 'UPSTREAM_RESPONDED', flow.response.status_code)
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            self.record(**event, outcome='UPSTREAM_RESPONDED', status=flow.response.status_code)

    def error(self, flow):
        event = flow.metadata.get('n2sf_browser_event')
        if event and event.get('stream_complete') and flow.response is not None:
            event['transport_interrupted'] = True
            self.response(flow)
            return
        self.finish_route(flow, 'UPSTREAM_UNCONFIRMED')
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            self.record(**event, outcome='UPSTREAM_UNCONFIRMED')


addons = [BrowserProxy()]
