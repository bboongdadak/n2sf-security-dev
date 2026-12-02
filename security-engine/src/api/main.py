import os
from datetime import UTC, datetime
from secrets import compare_digest
from typing import Annotated
from uuid import NAMESPACE_URL, uuid5

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from api.delivery import DeliveryError, publish_decision
from policy.decisions import POLICY_ID, decide
from schemas.decisions import DecisionRecord, ProxyDecision, ReanalysisRequired
from schemas.secore import SecoreSubmission

app = FastAPI(title="N2SF DIFC")


def authenticate_secore(
    token: Annotated[str | None, Header(alias="X-Ingest-Token")] = None,
) -> None:
    expected = os.environ.get("N2SF_DIFC_INGEST_TOKEN")
    if not expected:
        raise HTTPException(503, "secore_auth_unconfigured")
    if not token or not compare_digest(token.encode(), expected.encode()):
        raise HTTPException(401, "unauthorized_secore")


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(status_code=422, content={"detail": "invalid_secore_submission"})


@app.post(
    "/internal/secore-decisions",
    dependencies=[Depends(authenticate_secore)],
    responses={202: {"model": ReanalysisRequired}},
)
def receive_analysis(submission: SecoreSubmission) -> JSONResponse:
    destinations = os.environ.get("N2SF_DIFC_ALLOWED_DESTINATIONS", "external-llm")
    allowed = frozenset(value.strip() for value in destinations.split(",") if value.strip())
    try:
        outcome = decide(
            submission,
            allowed,
            allow_synthetic=os.environ.get("N2SF_DIFC_ALLOW_SYNTHETIC") == "1",
        )
    except ValueError:
        raise HTTPException(422, "analysis_binding_mismatch") from None

    if isinstance(outcome, ReanalysisRequired):
        return JSONResponse(status_code=202, content=outcome.model_dump(mode="json"))

    decision_id = uuid5(NAMESPACE_URL, f"n2sf/difc/decision/{submission.request_id}")
    record = DecisionRecord(
        decision_id=decision_id,
        request_id=submission.request_id,
        analysis_id=outcome.analysis_id,
        action=outcome.response.action,
        reason_code=outcome.response.reason_code,
        policy_version=POLICY_ID,
        created_at=datetime.now(UTC),
        original_grade=outcome.original_grade,
        effective_grade=outcome.effective_grade,
    )
    proxy_decision = ProxyDecision(
        **outcome.response.model_dump(),
        request_id=submission.request_id,
        decision_id=decision_id,
        original_text_sha256=submission.original.text_sha256,
    )
    try:
        publish_decision(submission, record, proxy_decision)
    except DeliveryError as exc:
        raise HTTPException(exc.status, exc.reason) from None
    return JSONResponse(
        content={
            "status": "delivered",
            "request_id": str(submission.request_id),
            "decision_id": str(decision_id),
        }
    )
