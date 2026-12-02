"""Serve local Qwen classification decisions for the supported AI chat sites."""

import argparse
import logging
import os
import re
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from gemini_combination import local_combination_reviewer
from gemini_ollama_runtime import GeminiGpuTransport, GeminiModelWarmup
from gemini_qwen_analysis import BrowserQwenAnalysis, model_settings
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from schemas.decisions import DecisionRequest, DecisionResponse
from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.llm import OllamaClient
from security_engine.storage.admin import AdminStore, AuditConflict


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
        try:
            return await app.state.browser_analysis.decide(request)
        except SQLAlchemyError:
            logging.getLogger(__name__).error("Browser decision audit unavailable")
            return DecisionResponse(action="HOLD", reason_code="qwen_audit_unavailable")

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
