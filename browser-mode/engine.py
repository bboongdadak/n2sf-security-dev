"""Browser decision gateway and administrator dashboard."""
import argparse
import hmac
import os
from pathlib import Path
import re

import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from ui_preflight import install_ui_preflight
from live_pilot import install_live_pilot
from pilot_contract import integration_enabled, mock_enabled
from security_engine.storage.admin import AdminStore
from audit_store import AuditStore

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(os.environ['N2SF_BROWSER_STATE'])
TOKEN = (STATE / 'engine.token').read_text().strip()
POLICY = ROOT / 'stack/security-engine/policies/classification/prototype.json'
DB = f'sqlite:///{STATE / "browser.sqlite3"}'
os.environ['N2SF_ADMIN_DATABASE_URL'] = DB


def load_paid_key(ref):
    from security_engine.engines.combination import live
    if os.environ.get('LLM_MODEL') != live.MODEL or not re.fullmatch(r'[1-9][0-9]*:[0-9]+',ref):
        raise ValueError('invalid_paid_session')
    pid, fd = ref.split(':')
    path = Path('/proc') / pid / 'fd' / fd
    info = path.stat()
    if (os.readlink(path) != '/memfd:n2sf-openai (deleted)' or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not 0 < info.st_size <= 4096):
        raise ValueError('invalid_paid_key_reference')
    os.environ['OPENAI_API_KEY'] = path.read_text(encoding='ascii')
    live._key()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['decision','dashboard','init'])
    args = parser.parse_args()
    if args.mode == 'init':
        AuditStore(STATE).recover_interrupted()
        store = AdminStore(DB, create_schema=True)
        store.close()
        return
    if args.mode == 'dashboard':
        from audit_api import create_console
        app = create_console(STATE)
        uvicorn.run(app, host='127.0.0.1', port=28883, access_log=False)
        return
    app = decision_app()
    uvicorn.run(app, host='127.0.0.1', port=28882, access_log=False)


def decision_app():
    ref = os.environ.pop('N2SF_PAID_KEY_REF',None)
    paid = ref is not None
    if paid:
        load_paid_key(ref)
        from paid_bridge import create_paid_bridge as factory
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost'])

        @app.post('/decisions')
        async def reject_unbound():
            return {'action':'HOLD','reason_code':'integration_grant_required'}
    else:
        model = os.environ.get('LLM_MODEL','qwen3:4b-instruct-2507-q4_K_M')
        if model.split(':',1)[0].lower() != 'qwen3':
            raise ValueError('missing_paid_session')
        import gemini_qwen_analysis
        from serve_browser_decision import create_app
        from track_b_bridge import create_bridge as factory
        timeout = int(os.environ.get('N2SF_BROWSER_ANALYSIS_TIMEOUT', '20'))
        if not 20 <= timeout <= 180:
            raise ValueError('invalid_browser_analysis_timeout')
        gemini_qwen_analysis.ANALYSIS_TIMEOUT = timeout
        app = create_app(classification_policy=POLICY, qwen_model=model)
    app.state.audit = AuditStore(STATE)
    install_live_pilot(app, STATE, TOKEN, bridge=factory(STATE,app), explicit_modes=True)
    install_ui_preflight(app, (STATE / 'ui-preflight.token').read_text().strip())
    from protection_gateway import install_protection
    install_protection(app, STATE)
    @app.middleware('http')
    async def authenticate(request, call_next):
        # The dedicated endpoint performs its own capability + origin check.
        if request.url.path == '/ui-preflight' and request.method == 'POST':
            if paid and not integration_enabled(STATE):
                return JSONResponse({'error':'paid_session_inactive'},status_code=403)
            return await call_next(request)
        if not hmac.compare_digest(request.headers.get('X-N2SF-Proxy-Token',''), TOKEN):
            return JSONResponse({'detail':'unauthorized'}, status_code=401)
        if paid and request.method == 'POST':
            if request.headers.get('origin') is not None:
                return JSONResponse({'detail':'invalid_origin'},status_code=403)
            if request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                return JSONResponse({'detail':'expected_json'},status_code=415)
        return await call_next(request)
    @app.get('/health')
    async def health():
        enabled = integration_enabled(STATE)
        mode = 'openai' if paid else 'track-b'
        if not enabled:
            mode = 'mock-fixtures' if not paid and mock_enabled(STATE) else 'inspection-only'
        return {'status':'ready','protected':bool(app.state.protection.refresh()),
                'paused':app.state.protection.paused,
                'combination_configured':paid or enabled or app.state.browser_analysis.combined is not None,
                'track_b_adapter':True,'synthetic_external_enabled':enabled,'decision_mode':mode}
    return app


if __name__ == '__main__':
    main()
