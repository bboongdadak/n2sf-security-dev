"""Institution-scoped lookup of audit principals and LLM usage sessions."""

from typing import Annotated, Literal

from fastapi import Depends, Query, Request
from pydantic import Field

from security_engine.core.models.base import BaseSchema, NonBlankStr
from security_engine.storage.admin_identity import list_llm_sessions, list_users, put_user


class DirectoryProfile(BaseSchema):
    principal_id: Annotated[NonBlankStr, Field(max_length=256)]
    display_name: Annotated[NonBlankStr, Field(max_length=256)] | None = None
    # Directory metadata only; the organization session is authorized separately.
    role: Literal["user", "administrator"] | None = None


def mount_identity_routes(app, store, parse_body, require_org):
    @app.get("/api/manage/users")
    def users(
        principal_id: str | None = Query(default=None, min_length=1, max_length=256),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        org: str = Depends(require_org),
    ):
        return list_users(store, org, principal_id, limit, offset)

    @app.put("/api/manage/users/profile")
    async def replace_profile(request: Request, org: str = Depends(require_org)):
        profile = await parse_body(request, DirectoryProfile, 8192)
        return put_user(store, org, profile)

    @app.get("/api/manage/llm-sessions")
    def llm_sessions(
        principal_id: str | None = Query(default=None, min_length=1, max_length=256),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        org: str = Depends(require_org),
    ):
        return list_llm_sessions(store, org, principal_id, limit, offset)
