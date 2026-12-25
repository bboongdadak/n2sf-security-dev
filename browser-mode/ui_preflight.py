"""Inspect a draft and issue at most one proxy grant. Delivery is recorded separately."""
import asyncio
import hmac
import json
import re
import sqlite3
import time
from uuid import uuid4
from fastapi import Request
from fastapi.responses import JSONResponse
from schemas.decisions import DecisionRequest
from pilot_contract import epoch, integration_enabled
from live_pilot import ChatScopeError
from session_guard import GUARD_ID
from audit_store import CONFIRM_SECONDS, REVIEW_SECONDS
from paid_history import UnverifiedHistory
from attachments import AttachmentError, MAX_BYTES, MAX_CHARS, extract, extracted_parts, metadata


def install_ui_preflight(app, token):
    jobs = {}
    active = None
    audit = getattr(app.state, 'audit', None)
    def response(data, status=200):
        return JSONResponse(data, status_code=status, headers={'Cache-Control': 'no-store'})

    def hold(reason):
        return {'state':'done','action':'HOLD','reason_code':reason,'may_submit':False}

    def save(rid, result, original, files):
        if not audit:
            return result
        try:
            audit.finish(rid, result, original, files)
        except (OSError, sqlite3.Error, ValueError):
            if result.get('grant_id'):
                app.state.live_pilot.cancel(result['grant_id'])
            return hold('audit_unavailable')
        return {**result, 'request_id':rid}

    def close_wait(job, result):
        job.pop('waiting', None)
        if 'timer' in job:
            job.pop('timer').cancel()
        job['result'] = result
        job['finished'] = time.monotonic()
        return result

    def expire(key):
        job = jobs.get(key)
        if job and 'waiting' in job:
            rid = job['waiting'][0].request_id
            try:
                item = audit.reviews(rid).get(rid)
                if item and item['status']=='REJECTED':
                    close_wait(job, dict(hold('admin_rejected'), action='BLOCK', request_id=rid))
                elif item and item['status']=='APPROVED' and not job['result'].get('confirmation_required'):
                    job['timer'] = asyncio.get_running_loop().call_later(CONFIRM_SECONDS, expire, key)
                else:
                    close_wait(job, dict(hold('review_expired'), request_id=rid))
            except (OSError, sqlite3.Error):
                close_wait(job, hold('audit_unavailable'))

    def poll_review(job, cancel=False, confirm=None):
        review, scope, attached, prompt = job['waiting']
        rid = review.request_id
        pilot = app.state.live_pilot
        try:
            item = audit.reviews(rid).get(rid)
            status = item['status'] if item else 'CANCELLED'
            if status == 'REJECTED':
                result = dict(hold('admin_rejected'), action='BLOCK')
            elif status == 'EXPIRED':
                result = hold('review_expired')
            elif cancel or status == 'CANCELLED':
                audit.cancel_review(rid)
                result = hold('review_cancelled')
            elif epoch(pilot.state) != review.generation or not integration_enabled(pilot.state):
                raise ValueError('review_context_changed')
            elif status == 'WAITING':
                return job['result']
            elif status == 'APPROVED':
                pilot.sync_scopes(review.generation)
                client, chat = pilot.scope_for(scope, required=True)
                if chat and pilot.chats[client]['root_request_id'] != review.thread_id:
                    raise ValueError('review_context_changed')
                if confirm is None:
                    if not job['result'].get('confirmation_required'):
                        key = job['result']['job_id']
                        expires = audit.start_confirmation(rid)
                        job['timer'].cancel()
                        job['timer'] = asyncio.get_running_loop().call_later(CONFIRM_SECONDS, expire, key)
                        job['result'] = dict(state='done', action='ALLOW', reason_code='admin_approved',
                            may_submit=False, confirmation_required=True, admin_approved=True, approved_prompt=prompt,
                            job_id=key, request_id=rid, expires_at=expires, attachment_text=attached)
                    return job['result']
                if (confirm != scope or not job['result'].get('confirmation_required') or pilot.busy()
                        or (active and not active.done())):
                    raise ValueError('review_context_changed')
                pilot.bridge.resume(review)
                result = pilot.issue_review(review, scope)
                if attached and result.get('may_submit'):
                    result['attachment_text'] = True
            else:
                raise ValueError('invalid_review')
        except (OSError, sqlite3.Error, ValueError, UnverifiedHistory):
            result = hold('review_context_changed')
            try:
                audit.cancel_review(rid)
                pilot.bridge.abandon(review)
            except (OSError, sqlite3.Error, ValueError):
                result = hold('audit_unavailable')
        return close_wait(job, dict(result, request_id=rid))

    async def run(job, original, scope, generation, rid, items, files):
        result = hold('ui_analysis_unavailable')
        waiting = None
        try:
            async with asyncio.timeout(380 if items else 200):
                prompt = await asyncio.to_thread(extract, original, items, files) if items else original
                guard = getattr(app.state, 'protection', None)
                if guard and guard.refresh() != jobs[job]['channel']:
                    result = hold('protection_lost')
                    return
                if generation is not None:
                    pilot=app.state.live_pilot
                    kwargs = {'request_id':rid} if audit else {}
                    if getattr(pilot.bridge, 'scoped_history', False):
                        client, chat = pilot.scope_for(scope, required=True)
                        # The engine binds the history to its own first grant, never a browser-supplied ID.
                        root = rid if chat is None else pilot.chats[client]['root_request_id']
                        if not root:
                            result = hold('history_unverified')
                            return
                        kwargs['thread_id'] = root
                    if getattr(pilot.bridge, 'paid', False):
                        if items:
                            kwargs['attachment_input'] = (original, extracted_parts(files))
                        if guard:
                            kwargs['is_protected'] = lambda: guard.refresh() == jobs[job]['channel']
                    review=await pilot.bridge.evaluate(prompt,generation,**kwargs)
                    if guard and guard.refresh() != jobs[job]['channel']:
                        pilot.bridge.abandon(review)
                        result = hold('protection_lost')
                        return
                    result=pilot.issue_review(review,scope)
                    if (audit and result['action'] == 'HOLD' and getattr(review,'reserve',None)
                            and review.response.action == 'HOLD'):
                        waiting = (review, scope, bool(items), prompt)
                    if items and result.get('may_submit'):
                        result['attachment_text'] = True
                    return
                if not hasattr(app.state, 'browser_analysis'):
                    result = hold('integration_mode_changed')
                    return
                decision = await app.state.browser_analysis.decide(DecisionRequest(
                    request_id=rid or job, destination='https://chatgpt.com', prompt=prompt))
            action, reason = decision.action, decision.reason_code
            if action not in ('ALLOW','MASK','BLOCK','HOLD') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', reason):
                raise ValueError('bad_decision')
            # Even ALLOW/MASK cannot release the currently unverified modern envelope.
            result = {'state':'done','action':action,'reason_code':reason,
                      'may_submit':False,'release_reason':'modern_release_unverified' if action in ('ALLOW','MASK') else reason}
        except AttachmentError as exc:
            result = hold(str(exc))
        except TimeoutError:
            result = hold('analysis_timeout')
        except Exception:
            result = hold('ui_analysis_unavailable')
        finally:
            if waiting:
                try:
                    expires = audit.finish(rid, result, original, files, wait=True)
                    jobs[job].update(waiting=waiting, result=dict(result, state='review',
                                     job_id=job, request_id=rid, expires_at=expires))
                    jobs[job]['timer'] = asyncio.get_running_loop().call_later(REVIEW_SECONDS, expire, job)
                except (OSError, sqlite3.Error, ValueError):
                    close_wait(jobs[job], hold('audit_unavailable'))
            else:
                close_wait(jobs[job], save(rid, result, original, files))

    @app.post('/ui-preflight')
    async def preflight(request: Request):
        nonlocal active
        # Separate capability; never accept the privileged proxy token here.
        if not re.fullmatch(r'chrome-extension://[a-p]{32}', request.headers.get('origin','')) or not hmac.compare_digest(request.headers.get('X-N2SF-UI-Token',''),token):
            return response({'error':'unauthorized'},401)
        guard = getattr(app.state, 'protection', None)
        channel = guard.refresh() if guard else None
        if guard and (not channel or request.headers.get('origin') != 'chrome-extension://' + GUARD_ID):
            return response({'error':'protection_required'},403)
        if request.headers.get('content-type','').split(';')[0].lower().strip() != 'application/json':
            return response({'error':'expected_json'},415)
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw)+len(chunk)>MAX_BYTES*4//3+512*1024: return response({'error':'body_too_large'},413)
            raw.extend(chunk)
        try:
            data = json.loads(raw)
            if type(data) is not dict: raise ValueError()
        except (ValueError, UnicodeError, RecursionError):
            return response({'error':'invalid_json'},400)
        if guard and guard.refresh() != channel:
            return response({'error':'protection_lost'},403)
        now = time.monotonic()
        for key in list(jobs):
            if 'finished' in jobs[key] and now-jobs[key]['finished']>300: del jobs[key]
        if set(data)=={'cancel_grant'} and isinstance(data['cancel_grant'],str) and re.fullmatch(r'[a-f0-9]{32}', data['cancel_grant']):
            pilot = getattr(app.state, 'live_pilot', None)
            return response({'cancelled':bool(pilot and pilot.cancel(data['cancel_grant']))})
        if set(data)=={'bind_scope','root_grant'}:
            pilot = getattr(app.state, 'live_pilot', None)
            return response({'bound':bool(pilot and pilot.bind_scope(data['bind_scope'], data['root_grant']))})
        if set(data) in ({'job_id'}, {'cancel_review'}, {'confirm_review','scope'}):
            key = data.get('job_id', data.get('cancel_review', data.get('confirm_review')))
            job = jobs.get(key) if isinstance(key,str) else None
            if job is None or job['channel'] != channel: return response({'error':'job_not_found'},404)
            if 'confirm_review' in data:
                if 'waiting' not in job or not job['result'].get('confirmation_required') or not data['scope']:
                    return response(hold('review_context_changed'))
                return response(poll_review(job, confirm=data['scope']))
            if 'cancel_review' in data:
                if 'waiting' in job:
                    poll_review(job, cancel=True)
                    return response({'cancelled':True})
                grant = job.get('result', {}).get('grant_id')
                return response({'cancelled':bool(grant and app.state.live_pilot.cancel(grant))})
            if 'waiting' in job:
                return response(poll_review(job))
            result = job.get('result',{'state':'pending'})
            if result.get('admin_approved'):
                return response(hold('review_context_changed'))
            return response(result)
        if (set(data)-{'prompt','scope','attachments','scope_error','attachment_error'}
                or not isinstance(data.get('prompt'),str) or not data['prompt'].strip()
                or len(data['prompt']) > (65536 if audit else MAX_CHARS)):
            return response({'error':'unsupported_prompt'},400)
        original = data['prompt']
        items = data.get('attachments', [])
        try:
            original.encode('utf-8')
            files = metadata(items) if 'attachments' in data else []
        except ValueError:
            return response({'error':'invalid_input'},400)
        try:
            rid = audit.begin(original,files) if audit else None
        except (OSError, sqlite3.Error, ValueError):
            return response(hold('audit_unavailable'))
        def immediate(result):
            return response(save(rid,result,original,files))

        if data.get('scope_error'):
            code = data['scope_error']
            code = code if isinstance(code,str) and re.fullmatch(r'scope_[a-z_]{1,40}',code) else 'scope_missing'
            return immediate(dict(hold('pilot_chat_scope_unverified'),scope_detail=code))
        if len(original) > MAX_CHARS:
            return immediate(hold('editor_too_long'))
        if data.get('attachment_error'):
            return immediate(hold('attachment_size_invalid'))
        pilot = getattr(app.state, 'live_pilot', None)
        generation=None
        if pilot is not None:
            if pilot.busy():
                save(rid,hold('analysis_busy'),original,files)
                return response({'error':'analysis_busy'},429)
            if integration_enabled(pilot.state) and pilot.bridge is not None:
                pilot.sync_scopes(epoch(pilot.state))
                generation=epoch(pilot.state)
                try:
                    pilot.scope_for(data.get('scope'), required=True)
                except ChatScopeError as exc:
                    pilot.trace('preflight_rejected', reason=exc.detail)
                    return immediate(exc.hold())
            elif not items:
                approval = pilot.issue(data['prompt'], data.get('scope'))
                if approval is not None: return immediate(approval)
        if (active is not None and not active.done()) or len(jobs)>=64:
            save(rid,hold('analysis_busy'),original,files)
            return response({'error':'analysis_busy'},429)
        job = 'ui-'+uuid4().hex
        jobs[job] = {'channel': channel}
        active = asyncio.create_task(run(job,original,data.get('scope'),generation,rid,items,files))
        return response({'state':'pending','job_id':job},202)
