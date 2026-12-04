"""Local UI inspection only: no forwarding authorization and no delivery receipt."""
import asyncio
import hmac
import json
import re
import time
from uuid import uuid4
from fastapi import Request
from fastapi.responses import JSONResponse
from schemas.decisions import DecisionRequest
from pilot_contract import epoch, integration_enabled


def install_ui_preflight(app, token):
    jobs = {}
    active = None
    def response(data, status=200):
        return JSONResponse(data, status_code=status, headers={'Cache-Control': 'no-store'})

    async def run(job, prompt, scope=None, generation=None):
        try:
            async with asyncio.timeout(200):
                if generation is not None:
                    pilot=app.state.live_pilot
                    review=await pilot.bridge.evaluate(prompt,generation)
                    jobs[job]['result']=pilot.issue_review(review,scope)
                    return
                decision = await app.state.browser_analysis.decide(DecisionRequest(
                    request_id=job, destination='https://chatgpt.com', prompt=prompt))
            action, reason = decision.action, decision.reason_code
            if action not in ('ALLOW','MASK','BLOCK','HOLD') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', reason):
                raise ValueError('bad_decision')
            # Even ALLOW/MASK cannot release the currently unverified modern envelope.
            jobs[job]['result'] = {'state':'done','action':action,'reason_code':reason,
                                   'may_submit':False,'release_reason':'modern_release_unverified' if action in ('ALLOW','MASK') else reason}
        except Exception:
            jobs[job]['result'] = {'state':'done','action':'HOLD','reason_code':'ui_analysis_unavailable','may_submit':False,'release_reason':'ui_analysis_unavailable'}
        finally:
            jobs[job]['finished'] = time.monotonic()

    @app.post('/ui-preflight')
    async def preflight(request: Request):
        nonlocal active
        # Separate capability; never accept the privileged proxy token here.
        if not re.fullmatch(r'chrome-extension://[a-p]{32}', request.headers.get('origin','')) or not hmac.compare_digest(request.headers.get('X-N2SF-UI-Token',''),token):
            return response({'error':'unauthorized'},401)
        if request.headers.get('content-type','').split(';')[0].lower().strip() != 'application/json':
            return response({'error':'expected_json'},415)
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw)+len(chunk)>65536: return response({'error':'body_too_large'},413)
            raw.extend(chunk)
        try:
            data = json.loads(raw)
            if type(data) is not dict: raise ValueError()
        except (ValueError, UnicodeError, RecursionError):
            return response({'error':'invalid_json'},400)
        now = time.monotonic()
        for key in list(jobs):
            if 'finished' in jobs[key] and now-jobs[key]['finished']>300: del jobs[key]
        if set(data)=={'cancel_grant'} and isinstance(data['cancel_grant'],str) and re.fullmatch(r'[a-f0-9]{32}', data['cancel_grant']):
            pilot = getattr(app.state, 'live_pilot', None)
            return response({'cancelled':bool(pilot and pilot.cancel(data['cancel_grant']))})
        if set(data)=={'bind_scope','root_grant'}:
            pilot = getattr(app.state, 'live_pilot', None)
            return response({'bound':bool(pilot and pilot.bind_scope(data['bind_scope'], data['root_grant']))})
        if set(data)=={'job_id'} and isinstance(data['job_id'],str):
            job = jobs.get(data['job_id'])
            if job is None: return response({'error':'job_not_found'},404)
            return response(job.get('result',{'state':'pending'}))
        if set(data) not in ({'prompt'},{'prompt','scope'}) or not isinstance(data['prompt'],str) or not data['prompt'].strip() or len(data['prompt'])>8192:
            return response({'error':'unsupported_prompt'},400)
        try: data['prompt'].encode('utf-8')
        except UnicodeError: return response({'error':'invalid_text'},400)
        pilot = getattr(app.state, 'live_pilot', None)
        generation=None
        if pilot is not None:
            if pilot.busy(): return response({'error':'analysis_busy'},429)
            if integration_enabled(pilot.state) and pilot.bridge is not None:
                pilot.sync_scopes(epoch(pilot.state))
                generation=epoch(pilot.state)
                try:
                    client,_=pilot.scope_for(data.get('scope'))
                    if client is None: raise ValueError()
                except ValueError:
                    return response({'state':'done','action':'HOLD','reason_code':'pilot_chat_scope_unverified','may_submit':False})
            else:
                approval = pilot.issue(data['prompt'], data.get('scope'))
                if approval is not None: return response(approval)
        if (active is not None and not active.done()) or len(jobs)>=64:
            return response({'error':'analysis_busy'},429)
        job = 'ui-'+uuid4().hex
        jobs[job] = {}
        active = asyncio.create_task(run(job,data['prompt'],data.get('scope'),generation))
        return response({'state':'pending','job_id':job},202)
