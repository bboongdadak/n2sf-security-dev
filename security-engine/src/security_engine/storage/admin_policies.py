"""Immutable, organization-scoped policy revisions used by the admin console."""

import json
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import DateTime, Integer, String, UniqueConstraint, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from security_engine.api.admin_models import BrowserProvider
from security_engine.engines.aggregation.rule_inference import RuleRegistry
from security_engine.engines.classification import ClassificationPolicy
from security_engine.storage.admin_db import DOCUMENT, AdminBase

PolicyKind = Literal["classification", "inference", "transfer"]
KINDS = ("classification", "inference", "transfer")


class TransferPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    destinations: dict[BrowserProvider, Literal["team_policy", "hold", "block"]]


class PolicyRevision(AdminBase):
    __tablename__ = "admin_policy_revisions"
    __table_args__ = (
        UniqueConstraint("organization_id", "kind", "version", name="uq_admin_policy_version"),
    )
    organization_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    document: Mapped[dict] = mapped_column(DOCUMENT)


def latest(session: Session, organization_id: str, kind: PolicyKind) -> PolicyRevision | None:
    return session.scalar(
        select(PolicyRevision)
        .where(PolicyRevision.organization_id == organization_id, PolicyRevision.kind == kind)
        .order_by(PolicyRevision.revision.desc())
        .limit(1)
    )


def validate_document(organization_id: str, kind: PolicyKind, document: dict) -> dict:
    if kind == "classification":
        policy = ClassificationPolicy.model_validate_json(json.dumps(document, allow_nan=False))
        if policy.organization_id != organization_id:
            raise ValueError("policy_organization_mismatch")
    elif kind == "inference":
        policy = RuleRegistry.model_validate_json(json.dumps(document, allow_nan=False))
    else:
        policy = TransferPolicy.model_validate(document)
    if not 1 <= len(policy.version) <= 64:
        raise ValueError("invalid_policy_version")
    return policy.model_dump(mode="json")


def as_record(row: PolicyRevision, *, include_document: bool = True) -> dict:
    stamp = row.created_at
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    result = {
        "kind": row.kind,
        "revision": row.revision,
        "version": row.version,
        "created_at": stamp.isoformat(),
        "source": "database",
    }
    if include_document:
        result["document"] = row.document
    return result
