"""Relational audit records; separate from the engine's reservation/evidence store."""

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, create_engine
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

DOCUMENT = JSON().with_variant(JSONB(), "postgresql")


class AdminBase(DeclarativeBase):
    pass


class BrowserObservationRecord(AdminBase):
    __tablename__ = "admin_browser_observations"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    provider: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))


class RequestRecord(AdminBase):
    __tablename__ = "admin_requests"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(256))
    principal_id: Mapped[str] = mapped_column(String(256))
    session_id: Mapped[str] = mapped_column(String(256))
    recipient_scope_id: Mapped[str] = mapped_column(String(256))
    destination_id: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        Index(
            "ix_admin_request_scope",
            "organization_id",
            "principal_id",
            "session_id",
            "recipient_scope_id",
        ),
        Index("ix_admin_request_created", "created_at"),
    )


class AnalysisRecord(AdminBase):
    __tablename__ = "admin_analyses"
    analysis_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("admin_requests.request_id"), index=True)
    input_id: Mapped[str] = mapped_column(String(36), index=True)
    variant: Mapped[str] = mapped_column(String(16))
    schema_version: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    text_hash: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    result: Mapped[dict] = mapped_column(DOCUMENT)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ClassificationRecord(AdminBase):
    __tablename__ = "admin_classifications"
    analysis_id: Mapped[str] = mapped_column(
        ForeignKey("admin_analyses.analysis_id"), primary_key=True
    )
    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    policy_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    result: Mapped[dict] = mapped_column(DOCUMENT)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DecisionRecord(AdminBase):
    __tablename__ = "admin_decisions"
    decision_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("admin_requests.request_id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("admin_analyses.analysis_id"))
    action: Mapped[str] = mapped_column(String(16))
    reason_code: Mapped[str] = mapped_column(String(80))
    policy_version: Mapped[str] = mapped_column(String(80))
    original_grade: Mapped[str | None] = mapped_column(String(1))
    effective_grade: Mapped[str | None] = mapped_column(String(1))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fingerprint: Mapped[str] = mapped_column(String(64))


class TransmissionRecord(AdminBase):
    __tablename__ = "admin_transmission_events"
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    attempt_id: Mapped[str] = mapped_column(String(36), index=True)
    request_id: Mapped[str] = mapped_column(ForeignKey("admin_requests.request_id"), index=True)
    decision_id: Mapped[str | None] = mapped_column(ForeignKey("admin_decisions.decision_id"))
    payload_analysis_id: Mapped[str | None] = mapped_column(
        ForeignKey("admin_analyses.analysis_id")
    )
    payload_text_hash: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(32))
    upstream_status: Mapped[int | None] = mapped_column(Integer)
    actual_recipient_scope_id: Mapped[str | None] = mapped_column(String(256))
    verified_delivery: Mapped[bool] = mapped_column(Boolean, default=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fingerprint: Mapped[str] = mapped_column(String(64))


def create_admin_engine(database_url: str) -> Engine:
    kwargs = {"pool_pre_ping": True, "hide_parameters": True}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
        if ":memory:" in database_url or database_url in {"sqlite://", "sqlite+pysqlite://"}:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(database_url, **kwargs)
    if engine.dialect.name == "sqlite":

        @sqlalchemy_event.listens_for(engine, "connect")
        def configure_sqlite(connection, _record):
            connection.isolation_level = None
            connection.execute("PRAGMA foreign_keys=ON")

        @sqlalchemy_event.listens_for(engine, "begin")
        def begin_sqlite(connection):
            # Serialize read-check-write operations for the local fallback too.
            connection.exec_driver_sql("BEGIN IMMEDIATE")

    return engine
