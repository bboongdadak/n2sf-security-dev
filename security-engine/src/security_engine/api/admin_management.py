"""Organization manager sessions, versioned policy publication and evaluations."""

import hashlib
import hmac
import json
import os
import secrets
from datetime import UTC, datetime
from threading import Lock
from time import monotonic
from urllib.parse import unquote

from fastapi import Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select

from security_engine.api.admin_evaluation import list_evaluations, run_evaluation
from security_engine.api.admin_policy import load_classification_policy
from security_engine.storage.admin_policies import (
    KINDS,
    PolicyKind,
    PolicyRevision,
    as_record,
    latest,
    validate_document,
)

COOKIE = "n2sf_organization_session"
TTL = 8 * 60 * 60


class ManagerLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: str = Field(min_length=1, max_length=256)
    key: str = Field(min_length=1, max_length=1024, repr=False)


class LocalManagerLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=0, strict=True)
    document: dict


def configured_managers(ingest_token: str) -> dict[str, bytes]:
    try:
        keys = json.loads(os.environ.get("N2SF_ADMIN_MANAGER_KEYS", "{}"))
        if (
            not isinstance(keys, dict)
            or not all(
                isinstance(org, str)
                and org.strip() == org
                and 0 < len(org) <= 256
                and isinstance(key, str)
                and 32 <= len(key) <= 1024
                and key != ingest_token
                for org, key in keys.items()
            )
            or len(set(keys.values())) != len(keys)
        ):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("invalid N2SF_ADMIN_MANAGER_KEYS configuration") from None
    return {org: hashlib.sha256(key.encode()).digest() for org, key in keys.items()}


def initial_policy(store, organization: str, kind: PolicyKind, browser_policy=None) -> dict:
    source = "template"
    if kind == "classification":
        base = store.classification_policy
        if browser_policy and browser_policy.organization_id == organization:
            base = browser_policy
        if base and base.organization_id == organization:
            document = base.model_dump(mode="json")
            source = "startup"
        else:
            document = {
                "organization_id": organization,
                "policy_id": "organization-classification",
                "version": "1",
                "statement_rules": [],
                "raw_rules": [],
                "public_approvals": [],
            }
    elif kind == "inference":
        document = {"version": "1", "rules": []}
    else:
        document = {
            "version": "1",
            "destinations": {
                host: "team_policy" for host in ("chatgpt.com", "claude.ai", "gemini.google.com")
            },
        }
    return {
        "kind": kind,
        "revision": 0,
        "version": document["version"],
        "document": document,
        "created_at": None,
        "source": source,
    }


def mount_management(
    app, store, parse_body, authenticate, ingest_token, reporting_organization, local_manager_port
):
    keys = configured_managers(ingest_token)
    browser_path = os.environ.get("N2SF_ADMIN_BROWSER_CLASSIFICATION_POLICY")
    browser_policy = load_classification_policy(browser_path) if browser_path else None
    sessions: dict[str, tuple[str, float]] = {}
    session_lock = Lock()

    def local_login_enabled(request: Request) -> bool:
        return bool(
            local_manager_port is not None
            and reporting_organization in keys
            and request.url.scheme == "http"
            and request.client
            and request.client.host == "127.0.0.1"
            and request.headers.getlist("host") == [f"127.0.0.1:{local_manager_port}"]
            and not any(
                name in {"forwarded", "x-real-ip"} or name.startswith("x-forwarded-")
                for name in request.headers
            )
        )

    def identity(request: Request) -> str | None:
        cookie = request.cookies.get(COOKIE, "")
        with session_lock:
            org, expiry = sessions.get(cookie, (None, 0))
            if expiry <= monotonic():
                sessions.pop(cookie, None)
                return None
            return org

    def require_organization(request: Request) -> str:
        org = identity(request)
        if org is None:
            raise HTTPException(401, "manager_login_required")
        scope = request.headers.get("X-N2SF-Manager-Organization")
        if scope is not None and unquote(scope) != org:
            raise HTTPException(401, "manager_session_changed")
        return org

    @app.get("/api/manage/session")
    def session_info(request: Request):
        org = identity(request)
        return {
            "authenticated": bool(org),
            "configured": bool(keys),
            "organization_id": org,
            "local_login_enabled": local_login_enabled(request),
        }

    def start_session(request: Request, organization: str):
        token = secrets.token_urlsafe(32)
        now = monotonic()
        with session_lock:
            sessions.pop(request.cookies.get(COOKIE, ""), None)
            for expired in [sid for sid, entry in sessions.items() if entry[1] <= now]:
                del sessions[expired]
            sessions[token] = (organization, now + TTL)
        response = JSONResponse({"authenticated": True, "organization_id": organization})
        response.set_cookie(
            COOKIE,
            token,
            max_age=TTL,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            path="/api",
        )
        return response

    @app.post("/api/manage/session")
    async def login(request: Request):
        credentials = await parse_body(request, ManagerLogin, 8192)
        if not keys:
            raise HTTPException(503, "manager_keys_not_configured")
        expected = keys.get(credentials.organization_id, bytes(32))
        if not hmac.compare_digest(hashlib.sha256(credentials.key.encode()).digest(), expected):
            raise HTTPException(401, "invalid_manager_credentials")
        return start_session(request, credentials.organization_id)

    @app.post("/api/manage/session/local")
    async def local_login(request: Request):
        if not local_login_enabled(request):
            raise HTTPException(404, "local_manager_login_unavailable")
        if (
            request.headers.getlist("origin") != [f"http://127.0.0.1:{local_manager_port}"]
            or request.headers.getlist("sec-fetch-site") != ["same-origin"]
            or request.headers.get("content-type", "").partition(";")[0].strip().lower()
            != "application/json"
        ):
            raise HTTPException(403, "dashboard_origin_required")
        await parse_body(request, LocalManagerLogin, 256)
        return start_session(request, reporting_organization)

    @app.delete("/api/manage/session")
    def logout(request: Request):
        with session_lock:
            sessions.pop(request.cookies.get(COOKIE, ""), None)
        response = Response(status_code=204)
        response.delete_cookie(COOKIE, path="/api")
        return response

    @app.get("/api/manage/policies")
    def policies(org: str = Depends(require_organization)):
        with store.sessions() as session:
            items = []
            for kind in KINDS:
                row = latest(session, org, kind)
                items.append(
                    as_record(row) if row else initial_policy(store, org, kind, browser_policy)
                )
            rows = session.scalars(
                select(PolicyRevision)
                .where(PolicyRevision.organization_id == org)
                .order_by(PolicyRevision.created_at.desc())
                .limit(50)
            )
            return {
                "organization_id": org,
                "items": items,
                "history": [as_record(row, include_document=False) for row in rows],
            }

    @app.put("/api/manage/policies/{kind}")
    async def publish(kind: PolicyKind, request: Request, org: str = Depends(require_organization)):
        incoming = await parse_body(request, PolicyUpdate, 256 * 1024)
        try:
            document = validate_document(org, kind, incoming.document)
        except ValidationError as exc:
            # Only field names and the validation code may leave the server.
            issue = exc.errors(include_input=False, include_context=False, include_url=False)[0]
            field = ".".join(str(part) for part in issue["loc"])
            raise HTTPException(
                422, f"invalid_policy_document: {field} ({issue['type']})"
            ) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with store.sessions.begin() as session:
            current = latest(session, org, kind)
            revision = current.revision if current else 0
            if (
                current
                and current.document == document
                and incoming.expected_revision in (revision, revision - 1)
            ):
                return as_record(current)
            if revision != incoming.expected_revision:
                raise HTTPException(409, "policy_revision_changed")
            base = initial_policy(store, org, kind, browser_policy)
            if (
                not current
                and base["source"] == "startup"
                and base["version"] == document["version"]
                and base["document"] != document
            ):
                raise HTTPException(409, "policy_version_in_use")
            used = session.scalar(
                select(PolicyRevision.revision).where(
                    PolicyRevision.organization_id == org,
                    PolicyRevision.kind == kind,
                    PolicyRevision.version == document["version"],
                )
            )
            if used is not None:
                raise HTTPException(409, "policy_version_in_use")
            row = PolicyRevision(
                organization_id=org,
                kind=kind,
                revision=revision + 1,
                version=document["version"],
                created_at=datetime.now(UTC),
                document=document,
            )
            session.add(row)
            session.flush()
            return as_record(row)

    @app.get(
        "/internal/organizations/{organization_id}/policies/{kind}",
        dependencies=[Depends(authenticate)],
    )
    def published(organization_id: str, kind: PolicyKind):
        if organization_id != reporting_organization:
            raise HTTPException(403, "organization_scope_mismatch")
        with store.sessions() as session:
            row = latest(session, organization_id, kind)
            if row is None:
                raise HTTPException(404, "published_policy_not_found")
            return as_record(row)

    @app.get("/api/manage/evaluations")
    def evaluations(org: str = Depends(require_organization)):
        return list_evaluations(store, org)

    @app.post("/api/manage/evaluations", status_code=201)
    def evaluate(org: str = Depends(require_organization)):
        return run_evaluation(store, org)

    return require_organization
