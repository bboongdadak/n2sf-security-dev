"""Organization directory and scoped LLM sessions derived from auditable requests."""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, mapped_column

from security_engine.storage.admin import _iso
from security_engine.storage.admin_db import AdminBase


class AuditUser(AdminBase):
    __tablename__ = "admin_users"
    organization_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    display_name: Mapped[str | None] = mapped_column(String(256))
    role: Mapped[str | None] = mapped_column(String(16))
    __table_args__ = (
        CheckConstraint("role IN ('user', 'administrator')", name="ck_admin_users_role"),
    )


class LLMSession(AdminBase):
    __tablename__ = "admin_llm_sessions"
    organization_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    principal_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    first_request_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_request_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "principal_id"],
            ["admin_users.organization_id", "admin_users.principal_id"],
        ),
    )


class LLMSessionRequest(AdminBase):
    __tablename__ = "admin_llm_session_requests"
    request_id: Mapped[str] = mapped_column(
        ForeignKey("admin_requests.request_id"), primary_key=True
    )
    organization_id: Mapped[str] = mapped_column(String(256))
    principal_id: Mapped[str] = mapped_column(String(256))
    session_id: Mapped[str] = mapped_column(String(256))
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "principal_id", "session_id"],
            [
                "admin_llm_sessions.organization_id",
                "admin_llm_sessions.principal_id",
                "admin_llm_sessions.session_id",
            ],
        ),
        Index("ix_admin_session_request_scope", "organization_id", "principal_id", "session_id"),
    )


def user_record(user):
    return {"principal_id": user.principal_id, "display_name": user.display_name, "role": user.role}


def put_user(store, organization, profile):
    with store.sessions.begin() as db:
        insert = pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
        values = profile.model_dump()
        statement = insert(AuditUser).values(organization_id=organization, **values)
        db.execute(
            statement.on_conflict_do_update(
                index_elements=[AuditUser.organization_id, AuditUser.principal_id],
                set_={
                    "display_name": statement.excluded.display_name,
                    "role": statement.excluded.role,
                },
            )
        )
        return {
            "organization_id": organization,
            **user_record(db.get(AuditUser, (organization, profile.principal_id))),
        }


def list_users(store, organization, principal_id, limit, offset):
    with store.sessions() as db:
        query = select(AuditUser).where(AuditUser.organization_id == organization)
        if principal_id is not None:
            query = query.where(AuditUser.principal_id == principal_id)
        users = db.scalars(query.order_by(AuditUser.principal_id).limit(limit).offset(offset))
        return {"organization_id": organization, "items": [user_record(user) for user in users]}


def list_llm_sessions(store, organization, principal_id, limit, offset):
    with store.sessions() as db:
        request_count = (
            select(func.count())
            .select_from(LLMSessionRequest)
            .where(
                LLMSessionRequest.organization_id == LLMSession.organization_id,
                LLMSessionRequest.principal_id == LLMSession.principal_id,
                LLMSessionRequest.session_id == LLMSession.session_id,
            )
            .correlate(LLMSession)
            .scalar_subquery()
        )
        query = select(LLMSession, request_count).where(LLMSession.organization_id == organization)
        if principal_id is not None:
            query = query.where(LLMSession.principal_id == principal_id)
        rows = db.execute(
            query.order_by(LLMSession.principal_id, LLMSession.session_id)
            .limit(limit)
            .offset(offset)
        )
        return {
            "organization_id": organization,
            "items": [
                {
                    "principal_id": row.principal_id,
                    "session_id": row.session_id,
                    "first_request_at": _iso(row.first_request_at),
                    "last_request_at": _iso(row.last_request_at),
                    "request_count": count,
                }
                for row, count in rows
            ],
        }
