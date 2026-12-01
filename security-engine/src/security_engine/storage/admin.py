"""Persistent audit history and scoped exposure projections.

This service records trusted producer observations. It does not issue transmission
approvals or replace InMemoryEvidenceStore's reservations and snapshot tokens.
"""

import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, inspect, literal, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from security_engine.api.admin_models import (
    AnalysisIngest,
    BrowserObservation,
    DecisionIngest,
    TransmissionIngest,
)
from security_engine.core.models import ScopeKey
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationResult,
    EvidenceKind,
    classify,
)
from security_engine.storage.admin_db import (
    AdminBase,
    AnalysisRecord,
    BrowserObservationRecord,
    ClassificationRecord,
    DecisionRecord,
    RequestRecord,
    TransmissionRecord,
    create_admin_engine,
)


class AuditConflict(ValueError):
    """An immutable identifier or a relationship conflicts with stored history."""


class AuditNotFound(ValueError):
    """A referenced record does not exist."""


def text_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _fingerprint(value) -> str:
    return text_digest(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def _iso(value: datetime) -> str:
    # SQLite returns naive UTC values; PostgreSQL may return its session timezone.
    return (
        value.replace(tzinfo=UTC).isoformat()
        if value.tzinfo is None
        else value.astimezone(UTC).isoformat()
    )


class AdminStore:
    def __init__(
        self,
        database_url: str,
        *,
        create_schema: bool = False,
        classification_policy: ClassificationPolicy | None = None,
    ):
        self.engine = create_admin_engine(database_url)
        self._browser_schema_ready = False
        self.classification_policy = classification_policy
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)
        if create_schema:
            self.create_schema()

    def create_schema(self) -> None:
        AdminBase.metadata.create_all(self.engine)
        self._browser_schema_ready = True

    def close(self) -> None:
        self.engine.dispose()

    def _lock(self, session: Session, namespace: str, identifier: str) -> None:
        if self.engine.dialect.name == "postgresql":
            key = int.from_bytes(
                hashlib.sha256(f"{namespace}:{identifier}".encode()).digest()[:8],
                "big",
                signed=True,
            )
            session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})

    @staticmethod
    def _replay(existing, fingerprint: str, identifier: str) -> dict | None:
        if existing is None:
            return None
        if existing.fingerprint != fingerprint:
            raise AuditConflict("identifier_content_conflict")
        return {"id": identifier, "created": False}

    def ingest_analysis(self, incoming: AnalysisIngest) -> dict:
        incoming = AnalysisIngest.model_validate(incoming)
        result = incoming.result
        data = incoming.model_dump(mode="json")
        fingerprint = _fingerprint(data)
        analysis_id = str(result.metadata.analysis_id)
        request_id = str(result.input.context.request_id)
        input_id = str(result.input.input_id)
        context = result.input.context
        with self.sessions.begin() as session:
            self._lock(session, "request", request_id)
            # The original ingestion API can also populate a pre-0003 database during an upgrade.
            if not self._browser_schema_ready:
                self._browser_schema_ready = inspect(session.connection()).has_table(
                    BrowserObservationRecord.__tablename__
                )
            if self._browser_schema_ready and session.get(BrowserObservationRecord, request_id):
                raise AuditConflict("request_source_conflict")
            self._lock(session, "analysis", analysis_id)
            self._lock(session, "input", input_id)
            record = session.get(AnalysisRecord, analysis_id)
            replay = self._replay(record, fingerprint, analysis_id)
            if record is None:
                request = session.get(RequestRecord, request_id)
                expected = {**incoming.scope.model_dump(), "destination_id": context.destination_id}
                if request is not None:
                    if any(getattr(request, key) != value for key, value in expected.items()):
                        raise AuditConflict("request_scope_conflict")
                else:
                    request = RequestRecord(
                        request_id=request_id, created_at=context.received_at, **expected
                    )
                    session.add(request)
                    session.flush()
                same_input = session.scalars(
                    select(AnalysisRecord).where(AnalysisRecord.input_id == input_id)
                ).all()
                for previous in same_input:
                    if previous.result["input"] != data["result"]["input"]:
                        raise AuditConflict("input_snapshot_conflict")
                    if previous.variant != incoming.variant:
                        raise AuditConflict("transformed_input_requires_new_id")
                record = AnalysisRecord(
                    analysis_id=analysis_id,
                    request_id=request_id,
                    input_id=input_id,
                    variant=incoming.variant,
                    schema_version=result.schema_version,
                    status=result.status.value,
                    text_hash=text_digest(result.input.text),
                    fingerprint=fingerprint,
                    result=data["result"],
                    recorded_at=datetime.now(UTC),
                )
                session.add(record)
            if self.classification_policy is not None:
                self._save_classification(
                    session, record, classify(result, self.classification_policy)
                )
        return replay or {"id": analysis_id, "created": True}

    @staticmethod
    def _save_classification(
        session: Session, record: AnalysisRecord, result: ClassificationResult
    ) -> dict:
        """Both ingestion paths hold the same analysis lock for this transaction."""
        if record.input_id != str(result.input_id) or record.status != result.analysis_status.value:
            raise AuditConflict("classification_analysis_mismatch")

        text_length = len(record.result["input"]["text"])
        statements = {item["statement_id"]: item for item in record.result["statements"]}
        for evidence in result.evidence:
            if any(span.end > text_length for span in evidence.source_spans):
                raise AuditConflict("classification_span_outside_input")
            if evidence.kind is EvidenceKind.STATEMENT:
                statement = statements.get(str(evidence.statement_id))
                spans = [span.model_dump(mode="json") for span in evidence.source_spans]
                if statement is None or spans != statement["source_spans"]:
                    raise AuditConflict("classification_statement_mismatch")
            if evidence.kind is EvidenceKind.PUBLIC_APPROVAL:
                spans = evidence.source_spans
                if len(spans) != 1 or spans[0].start != 0 or spans[0].end != text_length:
                    raise AuditConflict("classification_public_approval_requires_whole_input")

        key = dict(
            analysis_id=record.analysis_id,
            policy_id=result.policy_id,
            policy_version=result.policy_version,
        )
        existing = session.get(ClassificationRecord, key)
        data = result.model_dump(mode="json")
        if existing is not None:
            if existing.result != data:
                raise AuditConflict("classification_content_conflict")
            return {**key, "created": False}
        session.add(ClassificationRecord(**key, result=data, recorded_at=datetime.now(UTC)))
        return {**key, "created": True}

    def ingest_classification(self, incoming: ClassificationResult) -> dict:
        result = ClassificationResult.model_validate(incoming)
        analysis_id = str(result.analysis_id)
        with self.sessions.begin() as session:
            self._lock(session, "analysis", analysis_id)
            record = session.get(AnalysisRecord, analysis_id)
            if record is None:
                raise AuditNotFound("analysis_not_found")
            return self._save_classification(session, record, result)

    def ingest_decision(self, incoming: DecisionIngest) -> dict:
        incoming = DecisionIngest.model_validate(incoming)
        fingerprint = _fingerprint(incoming.model_dump(mode="json"))
        decision_id = str(incoming.decision_id)
        request_id = str(incoming.request_id)
        with self.sessions.begin() as session:
            self._lock(session, "request", request_id)
            self._lock(session, "decision", decision_id)
            replay = self._replay(
                session.get(DecisionRecord, decision_id), fingerprint, decision_id
            )
            if replay is not None:
                return replay
            analysis = session.get(AnalysisRecord, str(incoming.analysis_id))
            if analysis is None:
                raise AuditNotFound("analysis_not_found")
            if analysis.request_id != request_id:
                raise AuditConflict("decision_analysis_request_mismatch")
            values = incoming.model_dump()
            for key in ("request_id", "analysis_id", "decision_id"):
                values[key] = str(values[key])
            session.add(DecisionRecord(**values, fingerprint=fingerprint))
        return {"id": decision_id, "created": True}

    def ingest_transmission(self, incoming: TransmissionIngest) -> dict:
        incoming = TransmissionIngest.model_validate(incoming)
        fingerprint = _fingerprint(incoming.model_dump(mode="json"))
        event_id = str(incoming.event_id)
        request_id = str(incoming.request_id)
        attempt_id = str(incoming.attempt_id)
        with self.sessions.begin() as session:
            self._lock(session, "request", request_id)
            self._lock(session, "attempt", attempt_id)
            self._lock(session, "event", event_id)
            replay = self._replay(session.get(TransmissionRecord, event_id), fingerprint, event_id)
            if replay is not None:
                return replay
            request = session.get(RequestRecord, request_id)
            if request is None:
                raise AuditNotFound("request_not_found")
            decision = (
                session.get(DecisionRecord, str(incoming.decision_id))
                if incoming.decision_id
                else None
            )
            if incoming.decision_id and decision is None:
                raise AuditNotFound("decision_not_found")
            if decision and decision.request_id != request_id:
                raise AuditConflict("transmission_decision_request_mismatch")
            if decision and decision.action in {"BLOCK", "HOLD"}:
                if incoming.outcome != "NOT_FORWARDED":
                    raise AuditConflict("blocked_decision_cannot_claim_forwarding")
            payload = (
                session.get(AnalysisRecord, str(incoming.payload_analysis_id))
                if incoming.payload_analysis_id
                else None
            )
            if incoming.payload_analysis_id and payload is None:
                raise AuditNotFound("payload_analysis_not_found")
            if payload:
                if payload.request_id != request_id:
                    raise AuditConflict("payload_request_mismatch")
                if incoming.payload_text_hash and incoming.payload_text_hash != payload.text_hash:
                    raise AuditConflict("payload_text_hash_mismatch")
                if decision and decision.action == "MASK":
                    originals = session.scalars(
                        select(AnalysisRecord).where(
                            AnalysisRecord.request_id == request_id,
                            AnalysisRecord.variant == "original",
                        )
                    ).all()
                    if payload.variant != "masked" or payload.analysis_id != decision.analysis_id:
                        raise AuditConflict("mask_requires_final_payload_decision")
                    if not originals or any(
                        payload.input_id == original.input_id
                        or payload.text_hash == original.text_hash
                        for original in originals
                    ):
                        raise AuditConflict("mask_requires_distinct_reanalyzed_payload")
                if decision and decision.action == "ALLOW":
                    if payload.analysis_id != decision.analysis_id:
                        raise AuditConflict("allowed_payload_differs_from_decision")
            if incoming.verified_delivery:
                if incoming.actual_recipient_scope_id != request.recipient_scope_id:
                    raise AuditConflict("verified_recipient_scope_mismatch")
            previous_events = session.scalars(
                select(TransmissionRecord)
                .where(TransmissionRecord.attempt_id == attempt_id)
                .order_by(TransmissionRecord.recorded_at)
            ).all()
            for previous in previous_events:
                if previous.request_id != request_id or previous.decision_id != (
                    str(incoming.decision_id) if incoming.decision_id else None
                ):
                    raise AuditConflict("attempt_identity_conflict")
                if previous.outcome == "NOT_FORWARDED" or previous.verified_delivery:
                    raise AuditConflict("attempt_already_finalized")
                if previous.payload_analysis_id and previous.payload_analysis_id != (
                    str(incoming.payload_analysis_id) if incoming.payload_analysis_id else None
                ):
                    raise AuditConflict("attempt_payload_conflict")
                if previous.payload_text_hash and (
                    previous.payload_text_hash != incoming.payload_text_hash
                ):
                    raise AuditConflict("attempt_payload_hash_conflict")
                if previous.actual_recipient_scope_id and (
                    previous.actual_recipient_scope_id != incoming.actual_recipient_scope_id
                ):
                    raise AuditConflict("attempt_recipient_conflict")
                if incoming.outcome == "NOT_FORWARDED":
                    raise AuditConflict("uncertain_delivery_cannot_be_erased")
                if previous.outcome == "UPSTREAM_RESPONDED" and not incoming.verified_delivery:
                    raise AuditConflict("response_observation_requires_verified_resolution")
            values = incoming.model_dump()
            for key in (
                "event_id",
                "attempt_id",
                "request_id",
                "decision_id",
                "payload_analysis_id",
            ):
                if values[key] is not None:
                    values[key] = str(values[key])
            session.add(
                TransmissionRecord(**values, fingerprint=fingerprint, recorded_at=datetime.now(UTC))
            )
        return {"id": event_id, "created": True}

    def ingest_browser_observation(self, record: BrowserObservation) -> dict:
        identifier = str(record.request_id)
        with self.sessions.begin() as session:
            self._lock(session, "request", identifier)
            if session.get(RequestRecord, identifier):
                raise AuditConflict("request_source_conflict")
            existing = session.get(BrowserObservationRecord, identifier)
            if existing:
                if (existing.provider, existing.reason, _iso(existing.observed_at)) != (
                    record.provider,
                    record.reason,
                    _iso(record.observed_at),
                ):
                    raise AuditConflict("identifier_content_conflict")
                return {"id": identifier, "created": False}
            session.add(
                BrowserObservationRecord(
                    request_id=identifier,
                    observed_at=record.observed_at,
                    provider=record.provider,
                    action=record.action,
                    reason=record.reason,
                )
            )
        return {"id": identifier, "created": True}

    @staticmethod
    def _summary_query():
        def latest(model, date_column):
            return select(
                model,
                func.row_number()
                .over(
                    partition_by=model.request_id,
                    order_by=(date_column.desc(), list(model.__table__.primary_key)[0].desc()),
                )
                .label("rank"),
            ).subquery()

        analysis = latest(AnalysisRecord, AnalysisRecord.recorded_at)
        decision = latest(DecisionRecord, DecisionRecord.created_at)
        transmission = latest(TransmissionRecord, TransmissionRecord.recorded_at)
        return (
            select(
                RequestRecord.request_id,
                RequestRecord.created_at,
                RequestRecord.principal_id,
                RequestRecord.session_id,
                RequestRecord.destination_id,
                analysis.c.status.label("analysis_status"),
                func.coalesce(decision.c.action, "PENDING").label("action"),
                decision.c.reason_code,
                func.coalesce(transmission.c.outcome, "PENDING").label("transmission_status"),
                decision.c.original_grade,
                decision.c.effective_grade,
                literal("engine").label("source"),
            )
            .outerjoin(
                analysis,
                (analysis.c.request_id == RequestRecord.request_id) & (analysis.c.rank == 1),
            )
            .outerjoin(
                decision,
                (decision.c.request_id == RequestRecord.request_id) & (decision.c.rank == 1),
            )
            .outerjoin(
                transmission,
                (transmission.c.request_id == RequestRecord.request_id)
                & (transmission.c.rank == 1),
            )
            .union_all(
                select(
                    BrowserObservationRecord.request_id,
                    BrowserObservationRecord.observed_at,
                    literal(None),
                    literal(None),
                    BrowserObservationRecord.provider,
                    literal(None),
                    BrowserObservationRecord.action,
                    BrowserObservationRecord.reason,
                    literal("BROWSER_ONLY"),
                    literal(None),
                    literal(None),
                    literal("chrome_extension"),
                )
            )
        )

    def list_requests(
        self,
        *,
        q: str = "",
        action: str | None = None,
        outcome: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> dict:
        query = self._summary_query().subquery()
        statement = select(query)
        if q:
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            statement = statement.where(
                or_(
                    *(
                        query.c[name].ilike(f"%{escaped}%", escape="\\")
                        for name in ("request_id", "principal_id", "session_id", "destination_id")
                    )
                )
            )
        if action:
            statement = statement.where(query.c.action == action)
        if outcome:
            statement = statement.where(query.c.transmission_status == outcome)
        with self.sessions() as session:
            total = session.scalar(select(func.count()).select_from(statement.subquery()))
            rows = (
                session.execute(
                    statement.order_by(query.c.created_at.desc(), query.c.request_id)
                    .limit(limit)
                    .offset(offset)
                )
                .mappings()
                .all()
            )
        return {
            "items": [{**row, "created_at": _iso(row["created_at"])} for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def overview(self) -> dict:
        with self.sessions() as session:
            rows = session.execute(self._summary_query()).mappings().all()
        decisions = dict.fromkeys(("ALLOW", "MASK", "BLOCK", "HOLD", "PENDING"), 0)
        transmissions = dict.fromkeys(
            (
                "UPSTREAM_RESPONDED",
                "UPSTREAM_UNCONFIRMED",
                "NOT_FORWARDED",
                "PENDING",
                "BROWSER_ONLY",
            ),
            0,
        )
        for row in rows:
            decisions[row["action"]] += 1
            transmissions[row["transmission_status"]] += 1
        recent = sorted(rows, key=lambda row: row["created_at"], reverse=True)[:8]
        return {
            "total_requests": len(rows),
            "decisions": decisions,
            "transmissions": transmissions,
            "analysis_gaps": sum(
                row["source"] == "engine" and row["analysis_status"] != "success" for row in rows
            ),
            "recent_activity": [
                {
                    name: _iso(row[name]) if name == "created_at" else row[name]
                    for name in (
                        "request_id",
                        "created_at",
                        "action",
                        "transmission_status",
                        "destination_id",
                    )
                }
                for row in recent
            ],
        }

    @staticmethod
    def _decision_dict(row: DecisionRecord) -> dict:
        fields = (
            "decision_id",
            "analysis_id",
            "action",
            "reason_code",
            "policy_version",
            "original_grade",
            "effective_grade",
        )
        return {**{key: getattr(row, key) for key in fields}, "created_at": _iso(row.created_at)}

    @staticmethod
    def _event_dict(row: TransmissionRecord) -> dict:
        fields = (
            "event_id",
            "attempt_id",
            "request_id",
            "decision_id",
            "payload_analysis_id",
            "payload_text_hash",
            "outcome",
            "upstream_status",
            "verified_delivery",
            "actual_recipient_scope_id",
        )
        return {**{key: getattr(row, key) for key in fields}, "observed_at": _iso(row.observed_at)}

    @staticmethod
    def _projection(events, analyses, recipient_scope_id: str) -> dict:
        latest = {}
        for entry in events:
            latest[entry.attempt_id] = entry
        confirmed, uncertain = [], []
        issues = {"history_unverified"}
        for entry in latest.values():
            if entry.outcome == "NOT_FORWARDED":
                continue
            payload = analyses.get(entry.payload_analysis_id)
            item = AdminStore._event_dict(entry)
            item["analysis"] = payload.result if payload else None
            if entry.verified_delivery and entry.actual_recipient_scope_id == recipient_scope_id:
                confirmed.append(item)
            else:
                uncertain.append(item)
                issues.add("delivery_unknown")
                if entry.actual_recipient_scope_id not in (None, recipient_scope_id):
                    issues.add("route_mismatch")
            if payload is None:
                issues.add("analysis_missing")
            elif payload.status != "success":
                issues.add(f"analysis_{payload.status}")
        return {
            "confirmed": confirmed,
            "uncertain": uncertain,
            "issues": sorted(issues),
            "coverage": "partial",
            "source": "administrative_audit",
        }

    def detail(self, request_id: UUID | str) -> dict:
        identifier = str(request_id)
        with self.sessions() as session:
            request = session.get(RequestRecord, identifier)
            if request is None:
                browser = session.get(BrowserObservationRecord, identifier)
                if browser:
                    return {
                        "request": {
                            "request_id": identifier,
                            "destination_id": browser.provider,
                            "created_at": _iso(browser.observed_at),
                            "principal_id": None,
                            "session_id": None,
                            "recipient_scope_id": None,
                            "organization_id": None,
                        },
                        "source": "chrome_extension",
                        "browser_decision": {"action": browser.action, "reason": browser.reason},
                        "analyses": [],
                        "decisions": [],
                        "transmission_events": [],
                        "exposure": {"confirmed": 0, "uncertain": 0, "issues": []},
                    }
                raise AuditNotFound("request_not_found")
            analyses = session.scalars(
                select(AnalysisRecord)
                .where(AnalysisRecord.request_id == identifier)
                .order_by(AnalysisRecord.recorded_at)
            ).all()
            classifications = defaultdict(list)
            for row in session.scalars(
                select(ClassificationRecord)
                .join(AnalysisRecord)
                .where(AnalysisRecord.request_id == identifier)
                .order_by(
                    ClassificationRecord.recorded_at,
                    ClassificationRecord.policy_id,
                    ClassificationRecord.policy_version,
                )
            ):
                classifications[row.analysis_id].append(row.result)
            decisions = session.scalars(
                select(DecisionRecord)
                .where(DecisionRecord.request_id == identifier)
                .order_by(DecisionRecord.created_at)
            ).all()
            events = session.scalars(
                select(TransmissionRecord)
                .where(TransmissionRecord.request_id == identifier)
                .order_by(TransmissionRecord.recorded_at)
            ).all()
            exposure = self._projection(
                events, {entry.analysis_id: entry for entry in analyses}, request.recipient_scope_id
            )
            request_fields = (
                "request_id",
                "organization_id",
                "principal_id",
                "session_id",
                "recipient_scope_id",
                "destination_id",
            )
            return {
                "request": {
                    **{key: getattr(request, key) for key in request_fields},
                    "created_at": _iso(request.created_at),
                },
                "analyses": [
                    {
                        "analysis_id": row.analysis_id,
                        "variant": row.variant,
                        "text_hash": row.text_hash,
                        "result": row.result,
                        "classifications": classifications[row.analysis_id],
                    }
                    for row in analyses
                ],
                "decisions": [self._decision_dict(row) for row in decisions],
                "transmission_events": [self._event_dict(row) for row in events],
                "exposure": {
                    "confirmed": len(exposure["confirmed"]),
                    "uncertain": len(exposure["uncertain"]),
                    "issues": exposure["issues"],
                },
            }

    def exposure_state(self, scope: ScopeKey) -> dict:
        scope = ScopeKey.model_validate(scope)
        with self.sessions() as session:
            request_ids = select(RequestRecord.request_id).where(
                *(getattr(RequestRecord, key) == value for key, value in scope.model_dump().items())
            )
            analyses = session.scalars(
                select(AnalysisRecord).where(AnalysisRecord.request_id.in_(request_ids))
            ).all()
            events = session.scalars(
                select(TransmissionRecord)
                .where(TransmissionRecord.request_id.in_(request_ids))
                .order_by(TransmissionRecord.recorded_at)
            ).all()
            return self._projection(
                events, {entry.analysis_id: entry for entry in analyses}, scope.recipient_scope_id
            )
