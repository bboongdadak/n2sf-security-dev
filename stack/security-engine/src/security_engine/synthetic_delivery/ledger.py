"""Durable receiver acceptances and finite-policy checks in the dedicated audit DB."""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import Column, ForeignKey, LargeBinary, MetaData, String, Table, select
from sqlalchemy.types import JSON

from security_engine.api.admin_models import TransmissionIngest
from security_engine.core.models import AnalysisResult, ScopeKey
from security_engine.storage.admin import AdminStore

from .config import ClosedPolicy
from .protocol import wire_digest

metadata = MetaData()
scopes = Table(
    "synthetic_delivery_scopes",
    metadata,
    Column("session_id", String, primary_key=True),
    Column("scope", JSON, nullable=False),
    Column("policy", JSON, nullable=False),
    Column("classification_policy", JSON, nullable=False),
    Column("opened_at", String, nullable=False),
)
checks = Table(
    "synthetic_delivery_checks",
    metadata,
    Column("request_id", String, primary_key=True),
    Column("session_id", ForeignKey(scopes.c.session_id), nullable=False),
    Column("source_id", String, nullable=False),
    Column("matched_receipt_ids", JSON, nullable=False),
)
graph_checks = Table(
    "synthetic_graph_checks", metadata,
    Column("request_id", String, primary_key=True),
    Column("session_id", ForeignKey(scopes.c.session_id), nullable=False),
    Column("summary", JSON, nullable=False),
)
receipts = Table(
    "synthetic_delivery_receipts",
    metadata,
    Column("event_id", String, primary_key=True),
    Column("session_id", ForeignKey(scopes.c.session_id), nullable=False, index=True),
    Column("request_id", String, nullable=False, unique=True),
    Column("source_id", String, nullable=False),
    Column("wire_hash", String, nullable=False),
    Column("body", LargeBinary, nullable=False),
    Column("transmission", JSON, nullable=False),
)


@dataclass(frozen=True)
class PriorDelivery:
    event_id: str
    source_id: str
    analysis_id: str
    analysis: AnalysisResult | None = field(default=None, repr=False)
    observed_at: datetime | None = None


class DeliveryLedger:
    def __init__(self, store: AdminStore, *, create_schema: bool = True) -> None:
        self.store = store
        if create_schema:
            metadata.create_all(store.engine)

    def open(
        self, scope: ScopeKey, policy: ClosedPolicy, classification_policy: dict, now: datetime
    ) -> None:
        with self.store.engine.begin() as connection:
            connection.execute(
                scopes.insert().values(
                    session_id=scope.session_id,
                    scope=scope.model_dump(mode="json"),
                    policy=policy.model_dump(mode="json"),
                    classification_policy=classification_policy,
                    opened_at=now.isoformat(),
                )
            )

    def record_check(
        self, scope: ScopeKey, request_id: UUID, source: str, matches: list[PriorDelivery]
    ) -> None:
        with self.store.engine.begin() as connection:
            connection.execute(
                checks.insert().values(
                    request_id=str(request_id),
                    session_id=scope.session_id,
                    source_id=source,
                    matched_receipt_ids=[match.event_id for match in matches],
                )
            )

    def record_graph(self, scope: ScopeKey, request_id: UUID, summary: dict) -> None:
        with self.store.engine.begin() as connection:
            connection.execute(graph_checks.insert().values(request_id=str(request_id), session_id=scope.session_id, summary=summary))

    def graph_summary(self, scope: ScopeKey, request_id: str) -> dict | None:
        with self.store.engine.connect() as connection:
            return connection.execute(select(graph_checks.c.summary).where(graph_checks.c.request_id == request_id, graph_checks.c.session_id == scope.session_id)).scalar_one_or_none()

    def record_receipt(
        self, scope: ScopeKey, source: str, body: bytes, event: TransmissionIngest
    ) -> None:
        # The receiver accepts the exact bytes durably before publishing verified delivery.
        with self.store.engine.begin() as connection:
            connection.execute(
                receipts.insert().values(
                    session_id=scope.session_id,
                    source_id=source,
                    event_id=str(event.event_id),
                    request_id=str(event.request_id),
                    wire_hash=wire_digest(body),
                    body=body,
                    transmission=event.model_dump(mode="json"),
                )
            )
        result = self.store.ingest_transmission(event)
        if result != {"id": str(event.event_id), "created": True}:
            raise ValueError("synthetic_receipt_audit_not_created")

    def accepted(self, scope: ScopeKey) -> dict:
        with self.store.engine.connect() as connection:
            rows = connection.execute(
                select(receipts).where(receipts.c.session_id == scope.session_id)
            ).mappings()
            return {row["event_id"]: row for row in rows}
