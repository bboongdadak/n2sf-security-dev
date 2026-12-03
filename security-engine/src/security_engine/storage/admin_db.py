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


def admin_metadata():
    # These tables belong to the same database and are also needed by standalone migrations.
    from security_engine.storage import (  # noqa: F401
        admin_clients,
        admin_evaluation,
        admin_identity,
        admin_policies,
    )

    return AdminBase.metadata


class BrowserObservationRecord(AdminBase):
    __tablename__ = "admin_browser_observations"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    provider: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))


class BrowserDecisionLink(AdminBase):
    """The extension can report its correlation ID before a server has replied."""

    __tablename__ = "admin_browser_decision_links"
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("admin_browser_observations.request_id"), primary_key=True
    )
    decision_request_id: Mapped[str] = mapped_column(String(36), index=True)


class BrowserServerDecision(AdminBase):
    """Independent server receipt scoped to the real, trusted browser destination."""

    __tablename__ = "admin_browser_server_decisions"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(16))
    reason_code: Mapped[str] = mapped_column(String(80))
    policy_id: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fingerprint: Mapped[str] = mapped_column(String(64))


class BrowserNoticeLink(AdminBase):
    """A notice observation explicitly identifies the blocked request that triggered it."""

    __tablename__ = "admin_browser_notice_links"
    original_decision_request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    notice_decision_request_id: Mapped[str] = mapped_column(String(36), unique=True)
    notice_observation_id: Mapped[str] = mapped_column(
        ForeignKey("admin_browser_observations.request_id"), unique=True
    )


class WebProxyEventRecord(AdminBase):
    """One immutable proxy outcome per fresh outbound browser decision UUID."""

    __tablename__ = "admin_web_proxy_events"
    request_id: Mapped[str] = mapped_column(
        ForeignKey("admin_browser_server_decisions.request_id"), primary_key=True
    )
    outcome: Mapped[str] = mapped_column(String(32))
    upstream_status: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fingerprint: Mapped[str] = mapped_column(String(64))


class BrowserObservationGrant(AdminBase):
    """Write capability for the first processing event from the deciding extension."""

    __tablename__ = "admin_browser_observation_grants"
    decision_request_id: Mapped[str] = mapped_column(
        ForeignKey("admin_browser_server_decisions.request_id"), primary_key=True
    )
    digest: Mapped[str] = mapped_column(String(64))
    observation_id: Mapped[str | None] = mapped_column(String(36))


class GeminiAnalysisRecord(AdminBase):
    """Browser Qwen evidence; the original table name preserves existing audit histories."""

    __tablename__ = "admin_gemini_analyses"
    request_id: Mapped[str] = mapped_column(
        ForeignKey("admin_browser_server_decisions.request_id"), primary_key=True
    )
    prompt_digest: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16))
    job_token: Mapped[str] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(48))
    evidence: Mapped[dict | None] = mapped_column(DOCUMENT)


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


class RiskAssessmentRecord(AdminBase):
    __tablename__ = "admin_risk_assessments"
    assessment_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("admin_analyses.analysis_id"), index=True)
    pending_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    fingerprint: Mapped[str] = mapped_column(String(64))
    result: Mapped[dict] = mapped_column(DOCUMENT)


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


class DifcDecisionRecord(AdminBase):
    """Immutable policy receipt, including decisions made before a verified analysis exists."""

    __tablename__ = "admin_difc_decisions"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    decision_id: Mapped[str] = mapped_column(String(36), unique=True)
    destination_id: Mapped[str] = mapped_column(String(512))
    original_analysis_id: Mapped[str | None] = mapped_column(
        ForeignKey("admin_analyses.analysis_id")
    )
    replacement_analysis_id: Mapped[str | None] = mapped_column(
        ForeignKey("admin_analyses.analysis_id")
    )
    record: Mapped[dict] = mapped_column(DOCUMENT)
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DifcMaskAttempt(AdminBase):
    """An immutable slot reserved before applying a mask to an assessed body."""

    __tablename__ = "admin_difc_mask_attempts"
    request_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    ordinal: Mapped[int] = mapped_column(Integer, primary_key=True)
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


class DifcNotForwardedRecord(AdminBase):
    """Proxy observation for an immutable DIFC receipt without an analyzed request."""

    __tablename__ = "admin_difc_not_forwarded_events"
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    attempt_id: Mapped[str] = mapped_column(String(36), unique=True)
    request_id: Mapped[str] = mapped_column(
        ForeignKey("admin_difc_decisions.request_id"), index=True
    )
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
