"""Serve local Qwen classification decisions for the supported AI chat sites."""

import argparse
import asyncio
import hashlib
import logging
import os
import re
import secrets
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import uvicorn
from browser_destinations import BROWSER_ORIGINS
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from gemini_combination import local_combination_reviewer
from gemini_ollama_runtime import GeminiGpuTransport, GeminiModelWarmup
from gemini_qwen_analysis import BrowserQwenAnalysis, model_settings
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from schemas.decisions import DecisionRequest, DecisionResponse
from security_engine.api.admin_models import BrowserObservation
from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.llm import OllamaClient
from security_engine.storage.admin import AdminStore, AuditConflict, InvalidObservationGrant

OBSERVATION_HEADER = "X-N2SF-Observation-Token"


def observation_digest(origin: str, token: str) -> str:
    return hashlib.sha256(f"{origin}\0{token}".encode("ascii")).hexdigest()


def create_app(
    *,
    classification_policy: Path | None = None,
    qwen_model: str | None = None,
    qwen_gpu: bool = False,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        url = os.environ.get("N2SF_ADMIN_DATABASE_URL")
        if not url:
            raise RuntimeError("set N2SF_ADMIN_DATABASE_URL")
        policy_path = classification_policy or os.environ.get("N2SF_ADMIN_CLASSIFICATION_POLICY")
        if not policy_path:
            raise RuntimeError(
                "set N2SF_ADMIN_CLASSIFICATION_POLICY or pass --classification-policy"
            )
        policy = load_classification_policy(Path(policy_path))
        async with AsyncExitStack() as services:
            store = AdminStore(url)
            services.callback(store.close)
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
                store, client, settings.model, policy, reviewer, warmup=warmup
            )
            services.push_async_callback(analyzer.close)
            app.state.store = store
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
    async def decide(
        request: DecisionRequest, http: Request, response: Response
    ) -> DecisionResponse:
        # Only the original extension call can receive its receipt. Older clients
        # continue to consume the same policy response body, including on replay.
        origin = http.headers.get("origin")
        token = secrets.token_hex(32) if origin and request.destination in BROWSER_ORIGINS else None
        digest = observation_digest(origin, token) if token else None
        try:
            decision = await app.state.browser_analysis.decide(request, observation_grant=digest)
        except SQLAlchemyError:
            logging.getLogger(__name__).error("Browser decision audit unavailable")
            return DecisionResponse(action="HOLD", reason_code="qwen_audit_unavailable")
        if token:
            try:
                grades = await asyncio.to_thread(
                    app.state.store.observation_receipt_grades, request.request_id, digest
                )
            except SQLAlchemyError:
                # The verdict is already committed. The existing dashboard link
                # can deliver the observation when this optional lookup fails.
                logging.getLogger(__name__).warning("Browser observation grant unavailable")
                return decision
            if grades is not None:
                response.headers[OBSERVATION_HEADER] = token
                response.headers["Cache-Control"] = "no-store"
                for stage, grade in grades.items():
                    response.headers[f"X-N2SF-Grade-{stage}"] = grade
        return decision

    @app.post("/browser-observations")
    async def observe(request: Request) -> JSONResponse:
        origin = request.headers.get("origin")
        token = request.headers.get(OBSERVATION_HEADER, "")
        if not origin or not re.fullmatch("[0-9a-f]{64}", token):
            raise HTTPException(status_code=401, detail="invalid_observation_grant")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 1024:
                raise HTTPException(status_code=413, detail="request_too_large")
            body.extend(chunk)
        try:
            record = BrowserObservation.model_validate_json(bytes(body))
        except ValidationError:
            raise HTTPException(status_code=422, detail="invalid_browser_observation") from None
        try:
            result = await asyncio.to_thread(
                app.state.store.ingest_browser_observation,
                record,
                grant_digest=observation_digest(origin, token),
            )
        except InvalidObservationGrant:
            raise HTTPException(status_code=401, detail="invalid_observation_grant") from None
        return JSONResponse(result, status_code=201 if result["created"] else 200)

    return app


app = create_app()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18001)
    parser.add_argument("--classification-policy", type=Path, help="Organization policy JSON path")
    parser.add_argument("--qwen-model", help="Installed local Qwen3 model tag")
    parser.add_argument("--qwen-gpu", action="store_true", help="Preload Qwen on the local GPU")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    uvicorn.run(
        create_app(
            classification_policy=args.classification_policy,
            qwen_model=args.qwen_model,
            qwen_gpu=args.qwen_gpu,
        ),
        host="127.0.0.1",
        port=args.port,
        access_log=False,
    )
