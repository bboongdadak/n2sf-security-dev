import logging
from collections.abc import Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from policy.decisions import decide
from policy.mask_attempts import DEFAULT_MASK_ATTEMPT_DB, MaskAttemptStore
from schemas.decisions import (
    BoundAnalysis,
    DecisionRecord,
    DecisionRequest,
    DecisionResponse,
    RequestContext,
)

logger = logging.getLogger("uvicorn.error.difc")


def _log_record(record: DecisionRecord) -> None:
    logger.info("%s", record.model_dump_json())


def create_app(
    resolve_context: Callable[[DecisionRequest], RequestContext | None] | None = None,
    analyze: Callable[[DecisionRequest, int, str], BoundAnalysis | None] | None = None,
    record_sink: Callable[[DecisionRecord], None] | None = None,
    *,
    reserve_mask_attempt: Callable[[str], int | None] | None = None,
    allow_original_mask: bool = False,
) -> FastAPI:
    app = FastAPI(title="N2SF DIFC")
    write_record = _log_record if record_sink is None else record_sink
    if reserve_mask_attempt is None:
        reserve_mask_attempt = MaskAttemptStore(DEFAULT_MASK_ATTEMPT_DB).reserve

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "invalid_decision_request"})

    @app.post("/decisions", response_model=DecisionResponse, response_model_exclude_none=True)
    def post_decision(request: DecisionRequest) -> DecisionResponse:
        try:
            context = resolve_context(request) if resolve_context is not None else None
        except Exception:
            logger.warning("context_provider_failed request_id=%s", request.request_id)
            context = None

        def analyze_body(version: int, prompt: str) -> BoundAnalysis | None:
            return analyze(request, version, prompt) if analyze is not None else None

        try:
            outcome = decide(
                request,
                context,
                analyze_body,
                reserve_mask_attempt=reserve_mask_attempt,
                allow_original_mask=allow_original_mask,
            )
        except Exception:
            logger.error("decision_evaluation_failed request_id=%s", request.request_id)
            raise HTTPException(status_code=500, detail="decision_evaluation_failed") from None

        try:
            write_record(outcome.record)
        except Exception:
            logger.error("decision_record_unavailable request_id=%s", request.request_id)
            raise HTTPException(status_code=503, detail="decision_record_unavailable") from None
        return outcome.response

    return app


app = create_app()
