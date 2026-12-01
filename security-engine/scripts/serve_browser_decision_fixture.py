"""Serve local Qwen classification decisions for the supported AI chat sites."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import uvicorn
from browser_destinations import BROWSER_ORIGINS
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from gemini_combination import local_combination_reviewer
from gemini_ollama_runtime import GeminiGpuTransport, GeminiModelWarmup
from gemini_qwen_analysis import BrowserQwenAnalysis, model_settings, preview_policy
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from schemas.decisions import DecisionRequest, DecisionResponse
from security_engine.api.extension_demo import MASKED_TEXT, PUBLIC_TEXT
from security_engine.core.llm import OllamaClient
from security_engine.storage.admin import AdminStore, AuditConflict


def fixture_decision(request: DecisionRequest) -> DecisionResponse:
    if request.destination not in BROWSER_ORIGINS:
        return DecisionResponse(action="BLOCK", reason_code="destination_denied")
    if re.search(
        r"-----BEGIN (?:ENCRYPTED |RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----", request.prompt
    ):
        return DecisionResponse(action="BLOCK", reason_code="fixture_restricted")
    if request.prompt in ("공개 자료를 요약해 줘", PUBLIC_TEXT, MASKED_TEXT):
        return DecisionResponse(action="ALLOW", reason_code="fixture_public")
    if re.fullmatch(r"공유 코드 DEMO-[0-9]{4}", request.prompt):
        return DecisionResponse(
            action="MASK", reason_code="fixture_masked", masked_prompt=MASKED_TEXT
        )
    example = request.prompt.strip(" ")
    if re.fullmatch(r"회의 ?코드 BLUE-1234(?: 확인)?", example):
        return DecisionResponse(
            action="MASK",
            reason_code="fixture_masked",
            masked_prompt=example.replace("BLUE-1234", "[마스킹됨]"),
        )
    if request.prompt == "비공개 회의록 전송":
        return DecisionResponse(action="BLOCK", reason_code="fixture_restricted")
    return DecisionResponse(action="HOLD", reason_code="fixture_unrecognized")


def record_fixture_decision(
    store: AdminStore, request: DecisionRequest, decision: DecisionResponse
) -> None:
    # Only the digest, decision metadata and actual service host are retained.
    # The digest binds retries to the same request and response, including replacement text.
    if request.destination not in BROWSER_ORIGINS:
        return
    payload = json.dumps(
        [request.model_dump(mode="json"), decision.model_dump(mode="json")],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    store.record_browser_server_decision(
        request_id=request.request_id,
        provider=BROWSER_ORIGINS[request.destination],
        action=decision.action,
        reason_code=decision.reason_code,
        policy_id="browser-fixture-v1",
        request_fingerprint=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    )


def create_fixture_app(
    database: Path | None = None,
    *,
    browser_qwen: bool | None = None,
    gemini_qwen: bool | None = None,
    qwen_model: str | None = None,
    qwen_gpu: bool = False,
) -> FastAPI:
    # Keep older fixture callers and startup scripts working while accepting the shared option.
    if browser_qwen is None:
        browser_qwen = True if gemini_qwen is None else gemini_qwen
    elif gemini_qwen is not None and gemini_qwen != browser_qwen:
        raise ValueError("conflicting browser Qwen options")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        url = os.environ.get("N2SF_ADMIN_DATABASE_URL") if database is None else None
        demo_database = url is None
        if demo_database:
            path = (
                database or Path(__file__).resolve().parents[2] / ".runtime/admin-demo.sqlite3"
            ).resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            url = f"sqlite:///{path.as_posix()}"
        store = AdminStore(url, create_schema=demo_database)
        app.state.store = store
        app.state.browser_analysis = None
        async with AsyncExitStack() as services:
            services.callback(store.close)
            if browser_qwen:
                settings = model_settings(qwen_model)
                warmup = None
                if qwen_gpu:
                    warmup = GeminiModelWarmup(settings)
                    services.push_async_callback(warmup.close)
                    await warmup.start()
                    client = OllamaClient(settings, transport=GeminiGpuTransport())
                else:
                    client = OllamaClient(settings)
                await services.enter_async_context(client)
                reviewer = await services.enter_async_context(local_combination_reviewer())
                analyzer = BrowserQwenAnalysis(
                    store, client, settings.model, preview_policy(), reviewer, warmup=warmup
                )
                services.push_async_callback(analyzer.close)
                app.state.browser_analysis = analyzer
            yield

    app = FastAPI(title="N2SF 브라우저 판정 서버", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def require_local_post(request: Request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin")
            if origin is not None and not re.fullmatch(r"chrome-extension://[a-p]{32}", origin):
                return JSONResponse({"detail": "invalid_origin"}, status_code=403)
            if (
                request.headers.get("content-type", "").split(";")[0].strip().lower()
                != "application/json"
            ):
                return JSONResponse({"detail": "expected_json"}, status_code=415)
        return await call_next(request)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _error: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "invalid_decision_request"}, status_code=422)

    @app.exception_handler(AuditConflict)
    async def conflict(_request: Request, _error: AuditConflict) -> JSONResponse:
        return JSONResponse({"detail": "decision_record_conflict"}, status_code=409)

    @app.exception_handler(SQLAlchemyError)
    async def unavailable(_request: Request, _error: SQLAlchemyError) -> JSONResponse:
        return JSONResponse({"detail": "decision_record_unavailable"}, status_code=503)

    @app.post("/decisions", response_model=DecisionResponse, response_model_exclude_none=True)
    async def decide(request: DecisionRequest) -> DecisionResponse:
        if app.state.browser_analysis is not None:
            try:
                return await app.state.browser_analysis.decide(request)
            except SQLAlchemyError:
                logging.getLogger(__name__).error("Browser decision audit unavailable")
                return DecisionResponse(action="HOLD", reason_code="qwen_audit_unavailable")
        response = fixture_decision(request)
        await asyncio.to_thread(record_fixture_decision, app.state.store, request, response)
        return response

    return app


app = create_fixture_app()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18001)
    parser.add_argument("--database", type=Path, help="SQLite database shared with the dashboard")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--browser-qwen",
        "--gemini-qwen",
        dest="browser_qwen",
        action="store_true",
        help="Enforce local Qwen decisions on ChatGPT, Claude and Gemini (default)",
    )
    mode.add_argument(
        "--fixture-only",
        dest="browser_qwen",
        action="store_false",
        help="Use example decisions for isolated fixture tests",
    )
    parser.set_defaults(browser_qwen=True)
    parser.add_argument("--qwen-model", help="Installed local Qwen3 model tag")
    parser.add_argument("--qwen-gpu", action="store_true", help="Preload Qwen on the local GPU")
    args = parser.parse_args()
    if args.qwen_model and not args.browser_qwen:
        parser.error("--qwen-model requires --browser-qwen")
    if args.qwen_gpu and not args.browser_qwen:
        parser.error("--qwen-gpu requires --browser-qwen")
    uvicorn.run(
        create_fixture_app(
            args.database,
            browser_qwen=args.browser_qwen,
            qwen_model=args.qwen_model,
            qwen_gpu=args.qwen_gpu,
        ),
        host="127.0.0.1",
        port=args.port,
        access_log=False,
    )
