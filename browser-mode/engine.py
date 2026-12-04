"""Reuse the existing browser decision API and dedicated admin database."""
import argparse
import hmac
import os
from pathlib import Path

import uvicorn
from fastapi.responses import JSONResponse
from serve_browser_decision import create_app
from ui_preflight import install_ui_preflight
from live_pilot import install_live_pilot
from track_b_bridge import create_bridge
from pilot_contract import integration_enabled, mock_enabled
from security_engine.storage.admin import AdminStore
from security_engine.api.admin import create_app as create_admin
from security_engine.api.admin_policy import load_classification_policy

ROOT = Path(__file__).resolve().parents[1]
STATE = Path(os.environ['N2SF_BROWSER_STATE'])
TOKEN = (STATE / 'engine.token').read_text().strip()
POLICY = ROOT / 'stack/security-engine/policies/classification/prototype.json'
DB = f'sqlite:///{STATE / "browser.sqlite3"}'
os.environ['N2SF_ADMIN_DATABASE_URL'] = DB


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['decision','dashboard','init'])
    args = parser.parse_args()
    if args.mode == 'init':
        store = AdminStore(DB, create_schema=True)
        store.close()
        return
    if args.mode == 'dashboard':
        app = create_admin(DB, TOKEN, dashboard_dir=ROOT/'dashboard/dist', classification_policy=load_classification_policy(POLICY))
        from integration_dashboard import install_dashboard
        install_dashboard(app, STATE)
        @app.middleware('http')
        async def read_only(request, call_next):
            if request.method not in ('GET','HEAD'):
                return JSONResponse({'detail':'read_only'}, status_code=403)
            return await call_next(request)
        uvicorn.run(app, host='127.0.0.1', port=28883, access_log=False)
        return
    import gemini_qwen_analysis
    timeout = int(os.environ.get('N2SF_BROWSER_ANALYSIS_TIMEOUT', '20'))
    if not 20 <= timeout <= 180:
        raise ValueError('invalid_browser_analysis_timeout')
    gemini_qwen_analysis.ANALYSIS_TIMEOUT = timeout
    app = create_app(classification_policy=POLICY, qwen_model=os.environ.get('LLM_MODEL','qwen3:4b-instruct-2507-q4_K_M'))
    install_live_pilot(app, STATE, TOKEN, bridge=create_bridge(STATE,app), explicit_modes=True)
    install_ui_preflight(app, (STATE / 'ui-preflight.token').read_text().strip())
    @app.middleware('http')
    async def authenticate(request, call_next):
        # The dedicated endpoint performs its own capability + origin check.
        if request.url.path == '/ui-preflight' and request.method == 'POST':
            return await call_next(request)
        if not hmac.compare_digest(request.headers.get('X-N2SF-Proxy-Token',''), TOKEN):
            return JSONResponse({'detail':'unauthorized'}, status_code=401)
        return await call_next(request)
    @app.get('/health')
    async def health():
        return {'status':'ready','combination_configured':integration_enabled(STATE) or app.state.browser_analysis.combined is not None,'track_b_adapter':True,'synthetic_external_enabled':integration_enabled(STATE),'decision_mode':'track-b' if integration_enabled(STATE) else 'mock-fixtures' if mock_enabled(STATE) else 'inspection-only'}
    uvicorn.run(app, host='127.0.0.1', port=28882, access_log=False)


if __name__ == '__main__':
    main()
