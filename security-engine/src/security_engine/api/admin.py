"""Local administrative API and compiled dashboard host."""

import hmac
import os
import re
from datetime import date
from pathlib import Path
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.staticfiles import StaticFiles

from security_engine.api.admin_clients import BROWSER_HEARTBEAT, mount_client_routes
from security_engine.api.admin_identity import mount_identity_routes
from security_engine.api.admin_management import mount_management
from security_engine.api.admin_models import (
    AnalysisIngest,
    BrowserObservation,
    DecisionIngest,
    RiskAssessmentIngest,
    TransmissionIngest,
    WebProxyEvent,
)
from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.models import ScopeKey
from security_engine.engines.classification import ClassificationPolicy, ClassificationResult
from security_engine.storage.admin import AdminStore, AuditConflict, AuditNotFound

MAX_BODY_BYTES = 2 * 1024 * 1024
BROWSER_EVENTS = "/api/browser-observations"


def create_app(
    database_url: str,
    ingest_token: str,
    *,
    demo: bool = False,
    local_manager_port: int | None = None,
    dashboard_dir: str | Path | None = None,
    classification_policy: ClassificationPolicy | None = None,
) -> FastAPI:
    if not ingest_token or len(ingest_token) < 24:
        raise ValueError("ingest token must contain at least 24 characters")
    app = FastAPI(title="N2SF Administrative Audit", version="0.1.0")
    store = AdminStore(database_url, classification_policy=classification_policy)
    app.state.store = store
    app.state.demo = demo
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
    )

    @app.middleware("http")
    async def local_boundary(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin:
            expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
            browser_post = (
                request.url.path in (BROWSER_EVENTS, BROWSER_HEARTBEAT)
                and request.method == "POST"
                and re.fullmatch(r"chrome-extension://[a-p]{32}", origin)
            )
            if origin != expected and not browser_post:
                return JSONResponse({"detail": "origin_not_allowed"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'"
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def sanitized_request_error(_request: Request, _error: RequestValidationError):
        return JSONResponse({"detail": "invalid_request"}, status_code=422)

    @app.exception_handler(AuditConflict)
    async def conflict_error(_request: Request, error: AuditConflict):
        return JSONResponse({"detail": str(error)}, status_code=409)

    @app.exception_handler(AuditNotFound)
    async def missing_error(_request: Request, error: AuditNotFound):
        return JSONResponse({"detail": str(error)}, status_code=404)

    @app.exception_handler(IntegrityError)
    async def integrity_error(_request: Request, _error: IntegrityError):
        return JSONResponse({"detail": "record_conflict"}, status_code=409)

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _error: SQLAlchemyError):
        return JSONResponse({"detail": "database_unavailable"}, status_code=503)

    def authenticate(request: Request) -> None:
        supplied = request.headers.get("X-Ingest-Token", "")
        if not hmac.compare_digest(supplied.encode(), ingest_token.encode()):
            raise HTTPException(status_code=401, detail="invalid_ingest_token")

    async def parse_body(request: Request, model, limit=MAX_BODY_BYTES):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > limit:
                raise HTTPException(status_code=413, detail="request_too_large")
        try:
            return model.model_validate_json(bytes(body))
        except ValidationError:
            raise HTTPException(status_code=422, detail="invalid_ingestion_record") from None

    @app.get("/health")
    def health():
        with store.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ok", "database": store.engine.dialect.name, "demo": demo}

    def observer_key(extension_id: str) -> str:
        return hmac.new(
            ingest_token.encode(), f"browser-observation/v1/{extension_id}".encode(), "sha256"
        ).hexdigest()

    @app.post("/api/browser-link")
    def link_browser(request: Request):
        # The dashboard's isolated content script requests a write-only grant on its own origin.
        extension_id = request.headers.get("X-N2SF-Extension", "")
        if (
            request.url.hostname != "127.0.0.1"
            or request.headers.get("origin") != f"http://{request.headers.get('host')}"
            or request.headers.get("sec-fetch-site") != "same-origin"
            or not re.fullmatch("[a-p]{32}", extension_id)
        ):
            raise HTTPException(status_code=403, detail="dashboard_origin_required")
        return {"token": observer_key(extension_id)}

    def authenticate_observer(request: Request) -> None:
        origin = re.fullmatch(r"chrome-extension://([a-p]{32})", request.headers.get("origin", ""))
        if not origin or not hmac.compare_digest(
            request.headers.get("X-N2SF-Observer", "").encode(), observer_key(origin[1]).encode()
        ):
            raise HTTPException(status_code=401, detail="browser_link_required")

    reporting_org = os.environ.get("N2SF_ADMIN_ORGANIZATION") or (
        classification_policy.organization_id if classification_policy else "local"
    )
    require_org = mount_management(
        app, store, parse_body, authenticate, ingest_token, reporting_org, local_manager_port
    )
    mount_identity_routes(app, store, parse_body, require_org)
    mount_client_routes(
        app, store, authenticate, authenticate_observer, parse_body, require_org, reporting_org
    )

    @app.post(BROWSER_EVENTS)
    async def browser_observation(request: Request):
        authenticate_observer(request)
        record = await parse_body(request, BrowserObservation, 1024)
        result = store.ingest_browser_observation(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/analyses", dependencies=[Depends(authenticate)])
    async def ingest_analysis(request: Request):
        record = await parse_body(request, AnalysisIngest)
        result = store.ingest_analysis(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/classifications", dependencies=[Depends(authenticate)])
    async def ingest_classification(request: Request):
        record = await parse_body(request, ClassificationResult)
        result = store.ingest_classification(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/risk-assessments", dependencies=[Depends(authenticate)])
    async def ingest_risk_assessment(request: Request):
        record = await parse_body(request, RiskAssessmentIngest)
        result = store.ingest_risk_assessment(
            record.result, pending_observed_at=record.pending_observed_at
        )
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/decisions", dependencies=[Depends(authenticate)])
    async def ingest_decision(request: Request):
        record = await parse_body(request, DecisionIngest)
        result = store.ingest_decision(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/transmission-events", dependencies=[Depends(authenticate)])
    async def ingest_transmission(request: Request):
        record = await parse_body(request, TransmissionIngest)
        result = store.ingest_transmission(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.post("/internal/web-proxy-events", dependencies=[Depends(authenticate)])
    async def ingest_web_proxy_event(request: Request):
        record = await parse_body(request, WebProxyEvent, 1024)
        result = store.ingest_web_proxy_event(record)
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    @app.get("/internal/exposure-state", dependencies=[Depends(authenticate)])
    def exposure_state(
        organization_id: str,
        principal_id: str,
        session_id: str,
        recipient_scope_id: str,
    ):
        try:
            scope = ScopeKey(
                organization_id=organization_id,
                principal_id=principal_id,
                session_id=session_id,
                recipient_scope_id=recipient_scope_id,
            )
        except ValidationError:
            raise HTTPException(status_code=422, detail="invalid_scope") from None
        return store.exposure_state(scope)

    @app.get("/api/overview")
    def overview():
        return {**store.overview(), "demo": demo}

    @app.get("/api/requests")
    def requests(
        q: str = Query(default="", max_length=256),
        action: str | None = Query(default=None, pattern=r"^(ALLOW|MASK|BLOCK|HOLD|PENDING)$"),
        outcome: str | None = Query(
            default=None,
            pattern=r"^(UPSTREAM_RESPONDED|UPSTREAM_UNCONFIRMED|NOT_FORWARDED|PENDING|BROWSER_ONLY)$",
        ),
        limit: int = Query(default=25, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ):
        return store.list_requests(q=q, action=action, outcome=outcome, limit=limit, offset=offset)

    @app.get("/api/requests/{request_id}")
    def request_detail(request_id: UUID):
        return store.detail(request_id)

    @app.get("/api/console/requests")
    def console_requests(day: date | None = None, q: str = Query(default="", max_length=256)):
        return {"items": store.console_rows(day, q)}

    @app.get("/api/console/requests/{request_id}")
    def console_detail(request_id: UUID):
        return store.console_detail(request_id)

    if dashboard_dir is not None:
        root = Path(dashboard_dir).resolve()
        assets = root / "assets"
        if assets.is_dir():
            app.mount("/assets", StaticFiles(directory=assets), name="assets")
        index = root / "index.html"

        @app.get("/", include_in_schema=False)
        def dashboard():
            if not index.is_file():
                raise HTTPException(status_code=404, detail="dashboard_not_built")
            return FileResponse(index)

    return app


def app_from_env() -> FastAPI:
    def setting(name: str, default: str | None = None) -> str | None:
        return os.getenv(f"N2SF_ADMIN_{name}", os.getenv(f"ADMIN_{name}", default))

    database_url = setting("DATABASE_URL")
    ingest_token = setting("INGEST_TOKEN")
    if not database_url or not ingest_token:
        raise ValueError("N2SF_ADMIN_DATABASE_URL and N2SF_ADMIN_INGEST_TOKEN are required")
    policy_path = setting("CLASSIFICATION_POLICY")
    return create_app(
        database_url=database_url,
        ingest_token=ingest_token,
        demo=setting("DEMO", "0") == "1",
        dashboard_dir=setting("DASHBOARD_DIR"),
        classification_policy=load_classification_policy(policy_path) if policy_path else None,
    )
