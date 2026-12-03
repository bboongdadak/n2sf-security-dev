"""Institution-scoped synthetic evaluation history, separate from observed AI requests."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Index, String, select
from sqlalchemy.orm import Mapped, mapped_column

from security_engine.storage.admin_db import DOCUMENT, AdminBase


class EvaluationRun(AdminBase):
    __tablename__ = "admin_evaluation_runs"
    __table_args__ = (Index("ix_admin_evaluation_runs_org_time", "organization_id", "created_at"),)

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    suite_version: Mapped[str] = mapped_column(String(64))
    results: Mapped[dict] = mapped_column(DOCUMENT)

    def summary(self) -> dict:
        when = self.created_at
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return {
            "run_id": self.run_id,
            "organization_id": self.organization_id,
            "suite_version": self.suite_version,
            "created_at": when.isoformat(),
            **self.results,
        }


def latest_runs(session, organization_id: str) -> list[dict]:
    query = (
        select(EvaluationRun)
        .where(EvaluationRun.organization_id == organization_id)
        .order_by(EvaluationRun.created_at.desc(), EvaluationRun.run_id.desc())
        .limit(20)
    )
    return [row.summary() for row in session.scalars(query)]
