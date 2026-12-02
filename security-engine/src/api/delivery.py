"""Send a final decision to the configured admin API before releasing it to the proxy."""

import json
import os
from datetime import UTC, datetime
from http.client import HTTPException as HTTPClientError
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from schemas.decisions import DecisionRecord, ProxyDecision
from schemas.secore import SecoreSubmission


class DeliveryError(Exception):
    def __init__(self, reason: str, status: int = 503):
        super().__init__(reason)
        self.reason = reason
        self.status = status


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _endpoint(variable: str) -> str:
    url = os.environ.get(variable, "")
    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username
        or parts.fragment
    ):
        raise DeliveryError("delivery_endpoint_unconfigured")
    return url


def _request(url: str, token: str, payload: dict | None = None, *, read: bool = True) -> bytes:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if token:
        headers["X-Ingest-Token"] = token
    request = Request(url, data=data, headers=headers)
    with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=5) as response:
        if not 200 <= response.status < 300:
            raise DeliveryError("delivery_rejected")
        return response.read() if read else b""


def _same_saved_decision(base: str, token: str, record: DecisionRecord) -> bool:
    # The admin API includes created_at in its duplicate check. A retried POST
    # can return 409 even when the original decision was committed successfully.
    detail = json.loads(_request(f"{base}/api/requests/{record.request_id}", token))
    expected = record.model_dump(mode="json", exclude={"created_at", "request_id"})
    return (
        detail.get("source") == "engine"
        and detail.get("request", {}).get("request_id") == str(record.request_id)
        and any(
            row.get("created_at")
            and all(key in row and row[key] == value for key, value in expected.items())
            for row in detail.get("decisions", [])
        )
    )


def _check_registered_bodies(detail: dict, submission: SecoreSubmission) -> None:
    request = detail.get("request", {})
    scope = submission.scope.model_dump()
    if (
        request.get("request_id") != str(submission.request_id)
        or request.get("destination_id") != submission.destination_id
        or any(request.get(key) != value for key, value in scope.items())
    ):
        raise DeliveryError("admin_request_mismatch", 409)
    analyses = {row["analysis_id"]: row for row in detail.get("analyses", [])}
    for variant, body in (("original", submission.original), ("masked", submission.replacement)):
        if body is None:
            continue
        row = analyses.get(str(body.classification.analysis_id))
        if (
            row is None
            or row.get("variant") != variant
            or row.get("text_hash") != body.text_sha256
            or row.get("result", {}).get("input", {}).get("input_id")
            != str(body.classification.input_id)
        ):
            raise DeliveryError("admin_analysis_mismatch", 409)


def publish_decision(
    submission: SecoreSubmission, record: DecisionRecord, proxy: ProxyDecision
) -> None:
    base = _endpoint("N2SF_ADMIN_API_URL").rstrip("/")
    proxy_url = _endpoint("N2SF_PROXY_DECISION_URL")
    token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN", "")
    if not token:
        raise DeliveryError("admin_auth_unconfigured")
    releases_body = proxy.action in ("ALLOW", "MASK")
    try:
        detail = json.loads(_request(f"{base}/api/requests/{record.request_id}", token))
        _check_registered_bodies(detail, submission)
        try:
            receipt = json.loads(
                _request(f"{base}/internal/decisions", token, record.model_dump(mode="json"))
            )
            if not isinstance(receipt, dict) or receipt.get("id") != str(record.decision_id):
                raise DeliveryError("admin_receipt_mismatch")
        except HTTPError as exc:
            exc.close()
            if exc.code != 409:
                raise DeliveryError("admin_write_failed") from None
            if not _same_saved_decision(base, token, record):
                raise DeliveryError("decision_conflict", 409) from None
    except (URLError, OSError, HTTPClientError, ValueError, AttributeError, KeyError, TypeError):
        raise DeliveryError("admin_write_failed") from None

    if releases_body and any(
        body.risk_assessment.expires_at <= datetime.now(UTC)
        for body in (submission.original, submission.replacement)
        if body is not None
    ):
        raise DeliveryError("analysis_expired_before_delivery", 409)
    try:
        _request(
            proxy_url,
            os.environ.get("N2SF_PROXY_INGEST_TOKEN", ""),
            proxy.model_dump(mode="json", exclude_none=True),
            read=False,
        )
    except HTTPError as exc:
        exc.close()
        raise DeliveryError("proxy_rejected_decision") from None
    except (URLError, OSError, HTTPClientError, ValueError):
        raise DeliveryError("proxy_delivery_failed") from None
