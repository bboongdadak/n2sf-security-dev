"""Explicit loopback proxy: no transparent mode, no body streaming before decision."""
import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from mitmproxy import http
from contracts import DecisionRequest, DecisionResponse
from provider import CONFIG, HOSTS, MAX_BYTES, parse_submission, route, MODERN_PROMPT_PATH, parse_modern_inspection
from pilot_contract import (enabled as pilot_enabled, PREPARE as PILOT_PREPARE,
    SENTINEL_PREPARE, session_control_enabled, validate_session_control, integration_enabled, mock_enabled, epoch)


class BrowserProxy:
    def __init__(self):
        self.state = Path(os.environ['N2SF_BROWSER_STATE'])
        self.token = (self.state / 'engine.token').read_text().strip()
        self.url = f"http://127.0.0.1:{CONFIG['decision_port']}/decisions"
        self.timeout = 240

    @staticmethod
    def target(request):
        return request.host in HOSTS and request.port == 443

    def http_connect(self, flow):
        if not self.target(flow.request):
            self.stop(flow, 'destination_denied', 403)

    def server_connect(self, data):
        if data.server.address not in {(host,443) for host in HOSTS}:
            data.server.error = 'n2sf_destination_denied'

    def pilot_prepare(self, req):
        return req.method == 'POST' and req.path == PILOT_PREPARE and pilot_enabled(self.state)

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
            event = dict(request_id=rid, destination=req.host, action='ALLOW', reason_code='pilot_opaque_session_control')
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
        generation=epoch(self.state)
        integrated=integration_enabled(self.state)
        try:
            if req.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                raise ValueError('content_type')
            if not isinstance(req.raw_content, bytes) or not 0 < len(req.raw_content) <= MAX_BYTES:
                raise ValueError('body_size')
            async with httpx.AsyncClient(timeout=8, trust_env=False, follow_redirects=False) as client:
                result = await client.post(self.url.rsplit('/',1)[0]+'/ui-release', content=req.raw_content,
                    headers={'Content-Type':'application/json','X-N2SF-Proxy-Token':self.token,'X-N2SF-Pilot-Phase':phase})
            payload=result.json()
            candidate = payload.get('reason_code')
            if candidate in ('pilot_no_grant','pilot_request_unverified'):
                reason = candidate
            allowed = ('pilot_prepare_authorized',) if phase == 'prepare' else ('pilot_allow_authorized','pilot_mask_authorized')
            if result.status_code != 200 or candidate not in allowed or generation is None or epoch(self.state)!=generation or integrated!=integration_enabled(self.state):
                raise ValueError('not_authorized')
            if phase=='conversation' and integrated:
                from uuid import UUID
                linked=payload.get('request_id')
                if not isinstance(linked,str) or str(UUID(linked))!=linked: raise ValueError('decision_id_missing')
                rid=linked
            action = 'MASK' if candidate == 'pilot_mask_authorized' else 'ALLOW'
            event = {'request_id':rid,'destination':req.host,'action':action,'reason_code':candidate}
            if not self.record(**event,outcome='RELEASE_AUTHORIZED'):
                reason = 'audit_unavailable'
                raise ValueError('audit')
            flow.metadata['n2sf_browser_event'] = event
            return
        except Exception:
            self.schema_diagnostic(req,phase,reason)
            self.stop(flow,reason,403,rid)

    def diagnostic_prepare(self, req):
        return (req.method == 'POST' and req.path in ('/backend-api/f/conversation/prepare', '/backend-api/sentinel/chat-requirements/prepare')
                and (self.state / 'route-diagnostics.enabled').is_file())

    def schema_diagnostic(self, req, phase, reason):
        if not (self.state / 'route-diagnostics.enabled').is_file():
            return
        try:
            import re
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
            fd = os.open(self.state / 'conversation-schema.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as out:
                out.write(json.dumps(entry) + '\n')
        except Exception:
            pass

    def requestheaders(self, flow):
        req = flow.request
        req.stream = False
        if req.scheme != 'https' or not self.target(req):
            self.stop(flow, 'destination_denied', 403)
        elif req.headers.get('upgrade') or req.headers.get('content-encoding','identity').lower() != 'identity':
            self.stop(flow, 'unsupported_transport', 403)
        elif route(req.method, req.path) == 'deny' and not self.diagnostic_prepare(req) and not self.pilot_prepare(req) and not self.session_control(req):
            if (self.state / 'route-diagnostics.enabled').is_file():
                try:
                    import re
                    path, sep, _ = req.path.partition('?')

                    def shape(segment):
                        if re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,31}', segment) and not re.search(r'[0-9]{4,}', segment):
                            return segment
                        if re.fullmatch(r'[0-9a-fA-F.]{1,40}\.(?:css|js|woff2|png|svg)', segment):
                            return segment
                        if re.fullmatch(r'manifest-[0-9a-f]{8}\.js', segment):
                            return segment
                        return '<segment>' if segment else ''

                    entry = {
                        'method': req.method,
                        'path_shape': '/'.join(shape(x) for x in path.split('/')),
                        'has_query': bool(sep),
                        'path_only_policy': route(req.method, path)
                    }

                    fd = os.open(
                        self.state / 'route-diagnostics.jsonl',
                        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                        0o600
                    )
                    with os.fdopen(fd, 'a', encoding='utf-8') as out:
                        out.write(json.dumps(entry) + '\n')
                except Exception:
                    pass
            self.stop(flow, 'unsupported_route', 403)
        elif req.headers.get('content-length') and (not req.headers['content-length'].isdigit() or int(req.headers['content-length']) > MAX_BYTES):
            self.stop(flow, 'body_too_large', 413)

    def record(self, **entry):
        try:
            with (self.state / 'proxy-events.jsonl').open('a', encoding='utf-8') as out:
                out.write(json.dumps({'timestamp':datetime.now(timezone.utc).isoformat(), **entry})+'\n')
        except OSError:
            # Audit write failure must prevent release; response/error hooks cannot undo release.
            return False
        return True

    def stop(self, flow, reason, status=403, rid=None, action='HOLD'):
        rid = rid or uuid4().hex
        flow.response = http.Response.make(status, json.dumps({'request_id':rid,'action':action,'reason_code':reason}), {'Content-Type':'application/json','Cache-Control':'no-store'})
        self.record(request_id=rid, action=action, reason_code=reason, outcome='NOT_FORWARDED')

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
        req = flow.request
        rid = uuid4().hex
        kind = route(req.method, req.path)
        if self.target(req) and req.scheme == 'https' and self.session_control(req):
            self.forward_session_control(flow, rid)
            return
        if (self.target(req) and req.scheme == 'https' and req.method == 'POST'
                and pilot_enabled(self.state) and req.path in (PILOT_PREPARE, MODERN_PROMPT_PATH)):
            # No fallback or generic allow: the decision service must consume the grant.
            await self.pilot_release(flow,rid,'prepare' if req.path == PILOT_PREPARE else 'conversation')
            return
        if self.target(req) and req.scheme == 'https' and self.diagnostic_prepare(req):
            self.schema_diagnostic(req, 'sentinel_prepare' if req.path.startswith('/backend-api/sentinel/') else 'prepare', 'prepare_schema_unverified')
            self.stop(flow, 'prepare_schema_unverified', 403, rid)
            return
        if not self.target(req) or req.scheme != 'https' or kind == 'deny':
            self.stop(flow, 'unsupported_request', rid=rid)
            return
        if kind == 'read':
            if req.raw_content != b'':
                self.stop(flow, 'unexpected_read_body', rid=rid)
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
                if req.path == '/backend-api/f/conversation':
                    known = {'invalid_body_size', 'invalid_body', 'unsupported_fields',
                             'invalid_identifier', 'unsupported_model', 'invalid_flag',
                             'invalid_timezone', 'unsupported_messages', 'unsupported_message',
                             'unsupported_content', 'unsupported_parts', 'duplicate_key', 'invalid_json_constant'}
                    reason = str(exc) if str(exc) in known else 'invalid_json_or_encoding'
                    self.schema_diagnostic(req, 'conversation', reason)
                raise
            decision = await self.evaluate(DecisionRequest(request_id=rid, destination=f'https://{req.host}', prompt=submission.prompt, conversation_id=submission.conversation_id))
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
        if flow.response.headers.get('content-type','').lower().startswith('text/event-stream'):
            flow.response.stream = True

    def response(self, flow):
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            self.record(**event, outcome='UPSTREAM_RESPONDED', status=flow.response.status_code)

    def error(self, flow):
        event = flow.metadata.pop('n2sf_browser_event', None)
        if event:
            self.record(**event, outcome='UPSTREAM_UNCONFIRMED')


addons = [BrowserProxy()]
