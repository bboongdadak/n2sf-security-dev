"""Single in-memory grant for a synthetic, explicitly enabled browser trial."""
import hmac
import hashlib
import time
import json
import os
import re
from datetime import datetime, timezone
from uuid import uuid4
from fastapi import Request
from fastapi.responses import JSONResponse
from pilot_contract import ALLOW, MASK, MASKED, RELEASE_DETAILS, epoch, parse_body, followups_enabled, integration_enabled, mock_enabled
from provider import modern_uuid


class ChatScopeError(ValueError):
    """Keep the existing HOLD code and expose only a fixed, non-identifying detail."""

    def __init__(self, detail):
        super().__init__('pilot_chat_scope_unverified')
        self.detail = detail

    def hold(self):
        return dict(state='done', action='HOLD', reason_code=str(self),
                    scope_detail=self.detail, may_submit=False)


class Pilot:
    def __init__(self, state, clock=time.monotonic, *, bridge=None, explicit_modes=False):
        self.state, self.clock, self.grant = state, clock, None
        self.bridge, self.explicit_modes = bridge, explicit_modes
        self.last_release_id = None
        self.last_release_detail = None
        self.scope_generation = None
        self.chats = {}  # in-memory, generation-local, never logged
        self.used_messages = set()

    def sync_scopes(self, generation):
        if self.scope_generation != generation or not followups_enabled(self.state):
            self.chats.clear()
            self.used_messages.clear()
            self.scope_generation = generation

    def scope_for(self, scope, *, binding=False, required=False):
        # Legacy test/diagnostic calls without scope can only approve fresh turns.
        if scope is None:
            if required:
                raise ChatScopeError('scope_missing')
            return None, None
        if (type(scope) is not dict or set(scope) != {'client','chat_id'}
                or not isinstance(scope['client'], str)
                or not re.fullmatch(r'[0-9]{1,12}:(?:[0-9a-fA-F]{32}|[0-9a-fA-F-]{36})', scope['client'])
                or not (modern_uuid(scope['client'].partition(':')[2]) or re.fullmatch(r'[0-9a-fA-F]{32}',scope['client'].partition(':')[2]))):
            raise ChatScopeError('scope_client_invalid')
        client, chat = scope['client'], scope['chat_id']
        if chat == 'new':
            return client, None
        if not modern_uuid(chat):
            raise ChatScopeError('scope_route_unsupported')
        if not followups_enabled(self.state):
            raise ChatScopeError('scope_followups_disabled')
        info = self.chats.get(client)
        if any(k != client and x['chat'] == chat for k,x in self.chats.items()):
            raise ChatScopeError('scope_document_changed')
        if info is None:
            raise ChatScopeError('scope_chat_unregistered')
        if info['chat'] is None:
            if not binding:
                raise ChatScopeError('scope_binding_timeout' if self.clock()-info['released']>90 else 'scope_binding_pending')
        elif info['chat'] != chat:
            raise ChatScopeError('scope_chat_mismatch')
        return client, chat

    def bind_scope(self, scope, root_grant):
        generation = epoch(self.state)
        self.sync_scopes(generation)
        if not followups_enabled(self.state):
            return False
        try:
            client, chat = self.scope_for(scope, binding=True)
            if chat is None or client not in self.chats:
                return False
            info = self.chats[client]
            if (not isinstance(root_grant, str) or not hmac.compare_digest(info['root_grant'], root_grant)
                    or (info['chat'] is None and self.clock()-info['released']>90)):
                return False
            if info['chat'] is None:
                self.chats[client]['chat'] = chat
                self.trace('chat_bound', reason='browser_route_observed')
            return self.chats[client]['chat'] == chat
        except ValueError:
            return False

    def trace(self, event, *, phase=None, reason=None, grant=None, prepared=None):
        # Diagnostics only; never write tokens, message content, metadata values or IDs from the browser.
        if not (self.state / 'route-diagnostics.enabled').is_file():
            return
        row = {'timestamp': datetime.now(timezone.utc).isoformat(), 'event': event}
        if phase is not None: row['phase'] = phase
        if reason is not None: row['reason'] = reason
        if grant is not None: row['attempt'] = grant.get('trace_id')
        if prepared is not None: row['prepared'] = prepared
        try:
            fd = os.open(self.state / 'pilot-trace.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as out:
                out.write(json.dumps(row) + '\n')
        except OSError:
            pass

    def clear_grant(self):
        g=self.grant; self.grant=None
        if g and g.get('review') is not None:
            self.bridge.abandon(g['review'])

    def busy(self):
        g=self.grant
        if g and (g['generation']!=epoch(self.state) or g['expires']<=self.clock()):
            self.clear_grant(); g=None
        return g is not None

    def issue(self, prompt, scope=None):
        generation = epoch(self.state)
        if self.explicit_modes and not mock_enabled(self.state): return None
        if generation is None or prompt not in (ALLOW, MASK):
            self.trace('issue_not_applicable', reason='disabled' if generation is None else 'not_synthetic_fixture')
            return None
        action='ALLOW' if prompt==ALLOW else 'MASK'
        return self._issue(action, ALLOW if action=='ALLOW' else MASKED, scope, generation,
            'synthetic_pilot_'+action.lower())

    def issue_review(self, review, scope):
        r=review.response
        def withheld(reason):
            self.bridge.abandon(review)
            return dict(state='done',action='HOLD',reason_code=reason,may_submit=False)
        if r.action not in ('ALLOW','MASK'):
            return dict(state='done',action=r.action,reason_code=r.reason_code,may_submit=False,request_id=review.request_id)
        if not integration_enabled(self.state) or epoch(self.state)!=review.generation or review.approved is None:
            return withheld('integration_mode_changed')
        approved = review.approved if isinstance(review.approved, str) else review.approved.input.text
        result=self._issue(r.action, approved, scope, review.generation,r.reason_code,review=review)
        if not result['may_submit']:
            self.bridge.abandon(review)
        elif r.reason_code == 'admin_approved':
            self.grant['expires'] = self.clock() + 15
            result['admin_approved'] = True
        return result

    def _issue(self, action, approved, scope, generation, reason, *, review=None):
        self.sync_scopes(generation)
        if self.busy():
            self.trace('issue_rejected', reason='grant_busy', grant=self.grant)
            return dict(state='done', action='HOLD', reason_code='pilot_grant_busy', may_submit=False)
        try:
            client, chat = self.scope_for(scope, required=review is not None)
        except ChatScopeError as exc:
            self.trace('issue_rejected', reason=exc.detail)
            return exc.hold()
        self.grant = dict(prompt=approved, expires=self.clock()+60, prepared=None, action=action, generation=generation, trace_id=uuid4().hex, client=client, chat_id=chat, review=review)
        self.trace('issued', reason=action, grant=self.grant)
        result=dict(state='done', action=action, reason_code=reason, may_submit=True, approved_prompt=approved, grant_id=self.grant['trace_id'], track_followups=bool(followups_enabled(self.state) and client is not None and chat is None))
        if review is not None: result['request_id']=review.request_id
        return result

    def cancel(self, grant_id):
        g = self.grant
        if (g is None or epoch(self.state) != g['generation']
                or not hmac.compare_digest(g['trace_id'], grant_id)):
            return False
        self.clear_grant()
        self.trace('cancelled', reason='ui_submit_abandoned', grant=g)
        return True

    def authorize(self, raw, phase):
        self.last_release_id=None
        self.last_release_detail=None
        generation = epoch(self.state)
        self.sync_scopes(generation)
        g = self.grant
        if g and (generation != g['generation'] or g['expires'] <= self.clock()):
            self.trace('expired', phase=phase, reason='generation_changed' if generation != g['generation'] else 'expired', grant=g)
            self.clear_grant(); g = None
        if generation is None or (self.explicit_modes and not (integration_enabled(self.state) or mock_enabled(self.state))) or (phase == 'conversation' and g is None):
            self.trace('rejected', phase=phase, reason='disabled' if generation is None else 'absent')
            return 'pilot_no_grant'
        self.trace('received', phase=phase, grant=g, prepared=bool(g and g['prepared'] is not None))
        # One decision server event loop owns grants. Preparation is a distinct,
        # schema-checked control operation; it may occur before typing ends or
        # after the final submission. It never creates a prompt grant.
        try:
            followups = followups_enabled(self.state)
            data, prompt = parse_body(raw, phase, allow_followups=followups)
            chat = data.get('conversation_id')
            keys = ('action','model','parent_message_id','conversation_id','timezone','timezone_offset_min','is_do_not_remember')
            context = {k:data[k] for k in keys if k in data}
            if phase == 'prepare':
                if chat is not None and not (g and g['chat_id'] == chat) and not any(info['chat'] == chat for info in self.chats.values()):
                    raise ValueError('pilot_chat_scope_unverified')
                if g is not None and g['chat_id'] == chat:
                    if g['prepared'] is not None and g['prepared'] != context:
                        raise ValueError('pilot_context_mismatch')
                    g['prepared'] = context
                self.trace('authorized', phase=phase, reason='prepare' if g and g['chat_id']==chat else 'independent_prepare', grant=g if g and g['chat_id']==chat else None)
                return 'pilot_prepare_authorized'
            # Consume exactly once, including malformed or mismatched final attempts.
            self.grant = None
            if chat != g['chat_id'] or (chat is not None and not followups):
                raise ValueError('pilot_chat_scope_unverified')
            if g['prepared'] is not None and g['prepared'] != context:
                raise ValueError('pilot_context_mismatch')
            if not hmac.compare_digest(g['prompt'].encode(), prompt.encode()):
                raise ValueError('pilot_text_mismatch')
            if followups:
                message_key=hashlib.sha256(data['messages'][0]['id'].lower().encode('ascii')).digest()
                if message_key in self.used_messages or len(self.used_messages)>=1024:
                    raise ValueError('pilot_message_replay')
            scoped = followups and g['client'] is not None
            if scoped and chat is not None:
                client, verified_chat = self.scope_for({'client':g['client'],'chat_id':chat})
                if verified_chat != chat:
                    raise ValueError('pilot_chat_scope_unverified')
            if g.get('review') is not None:
                if not integration_enabled(self.state): raise ValueError('integration_mode_changed')
                self.bridge.release(g['review'])
                self.last_release_id=g['review'].request_id
            elif self.explicit_modes and not mock_enabled(self.state):
                raise ValueError('integration_mode_changed')
            if scoped:
                # The browser must bind a canonical URL after this fresh
                # synthetic grant. UI route continuity is not proof of upstream
                # chat identity or delivery. Never adopt an unrelated chat ID
                # from the prompt request alone.
                if chat is not None:
                    self.chats[client]['released'] = self.clock()
                else:
                    self.chats[g['client']] = {'chat':None,'released':self.clock(),'root_grant':g['trace_id'],
                                              'root_request_id':getattr(g.get('review'), 'request_id', None)}
                if len(self.chats) > 16:
                    oldest = min(self.chats,key=lambda key:self.chats[key]['released'])
                    del self.chats[oldest]
            if followups:
                self.used_messages.add(message_key)
            self.trace('authorized', phase=phase, reason=g['action'], grant=g)
            return 'pilot_'+g['action'].lower()+'_authorized'
        except Exception as exc:
            reason = str(exc) if isinstance(exc, ValueError) and str(exc) in RELEASE_DETAILS else 'parse_or_type_error'
            self.last_release_detail = reason
            self.trace('rejected', phase=phase, reason=reason, grant=g)
            # A failed background prepare must not cancel a different valid
            # final grant. A failed final attempt is never reusable.
            if phase == 'conversation':
                self.grant = None
                if g and g.get('review') is not None:
                    try: self.bridge.abandon(g['review'])
                    except Exception: pass
            return 'pilot_request_unverified'


def install_live_pilot(app, state, proxy_token, *, bridge=None, explicit_modes=False):
    pilot = Pilot(state, bridge=bridge, explicit_modes=explicit_modes)
    app.state.live_pilot = pilot
    @app.post('/ui-release')
    async def release(request: Request):
        if not hmac.compare_digest(request.headers.get('X-N2SF-Proxy-Token',''), proxy_token):
            return JSONResponse({'error':'unauthorized'}, status_code=401)
        if request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
            return JSONResponse({'error':'content_type'}, status_code=415)
        guard = getattr(app.state, 'protection', None)
        channel = guard.refresh() if guard else None
        if guard and (not channel or request.headers.get('X-N2SF-Channel') != channel):
            return JSONResponse({'error':'protection_required'}, status_code=403)
        phase = request.headers.get('X-N2SF-Pilot-Phase','')
        if phase not in ('prepare','conversation'):
            return JSONResponse({'error':'phase'}, status_code=400)
        body = bytearray()
        async for chunk in request.stream():
            if len(body)+len(chunk)>65536:
                return JSONResponse({'error':'body_size'}, status_code=413)
            body.extend(chunk)
        if guard and guard.refresh() != channel:
            return JSONResponse({'error':'protection_lost'}, status_code=403)
        result=pilot.authorize(bytes(body),phase)
        payload={'reason_code':result}
        if pilot.last_release_id is not None: payload['request_id']=pilot.last_release_id
        if pilot.last_release_detail is not None: payload['detail_code']=pilot.last_release_detail
        return JSONResponse(payload,status_code=200 if result in ('pilot_prepare_authorized','pilot_allow_authorized','pilot_mask_authorized') else 403, headers={'Cache-Control':'no-store'})
