"""Persistent audit history and scoped exposure projections.

This service records trusted producer observations. It does not issue transmission
approvals or replace InMemoryEvidenceStore's reservations and snapshot tokens.
"""

import hashlib
import hmac
import json
import re
from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta, timezone
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from sqlalchemy import case, func, inspect, literal, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from schemas.decisions import DecisionRecord as DifcPolicyRecord
from schemas.decisions import DecisionResponse
from security_engine.api.admin_models import (
    BROWSER_PROVIDERS,
    AnalysisIngest,
    BrowserObservation,
    DecisionIngest,
    RiskAssessmentIngest,
    TransmissionIngest,
    WebProxyEvent,
)
from security_engine.api.admin_policy import can_review_classification
from security_engine.core.models import AnalysisResult, InputDirection, PendingExposure, ScopeKey
from security_engine.engines.aggregation.risk.ledger import pending_content_digest
from security_engine.engines.aggregation.risk.models import RiskAssessmentResult
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationResult,
    EvidenceKind,
    classify,
)
from security_engine.storage.admin_db import (
    AnalysisRecord,
    BrowserDecisionLink,
    BrowserNoticeLink,
    BrowserObservationGrant,
    BrowserObservationRecord,
    BrowserServerDecision,
    ClassificationRecord,
    DecisionRecord,
    DifcDecisionRecord,
    DifcMaskAttempt,
    DifcNotForwardedRecord,
    GeminiAnalysisRecord,
    RequestRecord,
    RiskAssessmentRecord,
    TransmissionRecord,
    WebProxyEventRecord,
    create_admin_engine,
)
from security_engine.storage.admin_risk import matches_risk_evidence
from transformation.masking import MASK_TOKEN

_QWEN_SOURCES = ("browser_qwen", "gemini_qwen")


class AuditConflict(ValueError):
    """An immutable identifier or a relationship conflicts with stored history."""


class AuditNotFound(ValueError):
    """A referenced record does not exist."""


class InvalidObservationGrant(ValueError):
    """The extension has no current grant for this decision and provider."""


def text_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# Immutable legacy seed primary keys, including their risk pair.
# Live browser observations can use the very same policy and prompt as a seeded example.
SEED_REQUEST_IDS = frozenset(
    str(uuid5(NAMESPACE_URL, f"n2sf-admin-demo-v1/{name}"))
    for name in (
        "public",
        "masked",
        "blocked",
        "held",
        "unknown",
        "partial",
        "waiting",
        "unverified",
        "internal-budget",
        "masked-header",
    )
) | {"c0072981-7749-5fca-9ce6-676771daa701", "14327083-48e7-576d-a8c1-ab6604b90637"}


def admin_request_id(wire_id: str) -> UUID:
    """Retain wire UUIDs and give opaque DIFC request identifiers a stable namespace."""
    if len(wire_id) in (32, 36):
        try:
            parsed = UUID(wire_id)
        except ValueError:
            pass
        else:
            if wire_id.lower() in (parsed.hex, str(parsed)):
                return parsed
    return uuid5(NAMESPACE_URL, "n2sf:difc:request:" + wire_id)


def _fingerprint(value) -> str:
    return text_digest(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")))


def _utc(value: datetime) -> datetime:
    # SQLite returns naive UTC values; PostgreSQL may return its session timezone.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat()


_GEMINI_LEASE = timedelta(minutes=5)
_GEMINI_FAILURES = {
    "model_warming",
    "model_unavailable",
    "model_not_installed",
    "model_version_mismatch",
    "invalid_model_response",
    "analysis_timeout",
    "analysis_busy",
    "analysis_interrupted",
    "analysis_failed",
    "unsupported_input",
}


def _gemini_lease_expired(row: GeminiAnalysisRecord, now: datetime) -> bool:
    updated_at = row.updated_at
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=UTC)
    return updated_at + _GEMINI_LEASE <= now


def _gemini_mask_from_spans(prompt: str, spans) -> str:
    """Recreate a reviewed transformation without retaining its source or replacement text."""
    parts = []
    previous_end = 0
    for start, end in spans:
        if (
            type(start) is not int
            or type(end) is not int
            or not previous_end <= start < end <= len(prompt)
        ):
            raise AuditConflict("invalid_gemini_mask_spans")
        parts.extend((prompt[previous_end:start], MASK_TOKEN))
        previous_end = end
    parts.append(prompt[previous_end:])
    masked = "".join(parts)
    if not spans or masked == prompt:
        raise AuditConflict("invalid_gemini_mask_spans")
    return masked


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
        self._difc_schema_ready = False
        self._correlation_schema_ready = False
        self._grant_schema_ready = False
        self._notice_schema_ready = False
        self._web_proxy_schema_ready = False
        self._policy_schema_ready = False
        self._not_forwarded_schema_ready = False
        self._risk_schema_ready = False
        self._gemini_schema_ready = False
        self.classification_policy = classification_policy
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)
        if create_schema:
            self.create_schema()

    def create_schema(self) -> None:
        from security_engine.storage.admin_db import admin_metadata
        from security_engine.storage.admin_identity_0014 import install

        with self.engine.begin() as connection:
            admin_metadata().create_all(connection)
            install(connection)
        self._browser_schema_ready = True
        self._difc_schema_ready = True
        self._correlation_schema_ready = True
        self._grant_schema_ready = True
        self._notice_schema_ready = True
        self._web_proxy_schema_ready = True
        self._not_forwarded_schema_ready = True
        self._risk_schema_ready = True
        self._gemini_schema_ready = True

    def close(self) -> None:
        self.engine.dispose()

    def _has_policy_schema(self, session: Session) -> bool:
        if not self._policy_schema_ready:
            self._policy_schema_ready = inspect(session.connection()).has_table(
                "admin_policy_revisions"
            )
        return self._policy_schema_ready

    def browser_policy_snapshot(self, organization: str) -> tuple[dict | None, dict | None]:
        from security_engine.storage.admin_policies import latest

        with self.sessions() as session:
            if not self._has_policy_schema(session):
                return None, None
            classification = latest(session, organization, "classification")
            transfer = latest(session, organization, "transfer")
            return (
                classification.document if classification else None,
                transfer.document if transfer else None,
            )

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
        with self.sessions.begin() as session:
            return self._ingest_analysis(session, incoming)

    def _has_difc_schema(self, session: Session) -> bool:
        if not self._difc_schema_ready:
            self._difc_schema_ready = inspect(session.connection()).has_table(
                DifcDecisionRecord.__tablename__
            )
        return self._difc_schema_ready

    def _has_correlation_schema(self, session: Session) -> bool:
        if not self._correlation_schema_ready:
            self._correlation_schema_ready = inspect(session.connection()).has_table(
                BrowserServerDecision.__tablename__
            )
        return self._correlation_schema_ready

    def _has_grant_schema(self, session: Session) -> bool:
        if not self._grant_schema_ready:
            self._grant_schema_ready = inspect(session.connection()).has_table(
                BrowserObservationGrant.__tablename__
            )
        return self._grant_schema_ready

    def _has_notice_schema(self, session: Session) -> bool:
        if not self._notice_schema_ready:
            self._notice_schema_ready = inspect(session.connection()).has_table(
                BrowserNoticeLink.__tablename__
            )
        return self._notice_schema_ready

    def _has_web_proxy_schema(self, session: Session) -> bool:
        if not self._web_proxy_schema_ready:
            self._web_proxy_schema_ready = inspect(session.connection()).has_table(
                WebProxyEventRecord.__tablename__
            )
        return self._web_proxy_schema_ready

    def _add_observation_grant(self, session: Session, rid: str, digest: str | None) -> None:
        if digest is not None and self._has_grant_schema(session):
            session.flush()
            session.add(BrowserObservationGrant(decision_request_id=rid, digest=digest))

    def observation_receipt_grades(self, request_id: str, digest: str) -> dict[str, str] | None:
        """Return optional display grades only to the holder of this decision's new grant."""
        with self.sessions() as session:
            if not self._has_grant_schema(session):
                return None
            rid = str(admin_request_id(request_id))
            grant = session.get(BrowserObservationGrant, rid)
            if grant is None or not hmac.compare_digest(grant.digest, digest):
                return None
            if not self._has_gemini_schema(session):
                return {}
            evidence = GeminiAnalysisRecord.evidence
            review = evidence["combination_review"]
            row = (
                session.execute(
                    select(
                        func.coalesce(
                            review["reviewed_original_grade"].as_string(),
                            evidence["classification"]["recommended_grade"].as_string(),
                        ).label("original"),
                        review["effective_grade"].as_string().label("effective"),
                        review["replacement_effective_grade"].as_string().label("replacement"),
                    ).where(GeminiAnalysisRecord.request_id == rid)
                )
                .mappings()
                .first()
            )
            return {key: value for key, value in (row or {}).items() if value in ("C", "S", "O")}

    def _has_not_forwarded_schema(self, session: Session) -> bool:
        if not self._not_forwarded_schema_ready:
            self._not_forwarded_schema_ready = inspect(session.connection()).has_table(
                DifcNotForwardedRecord.__tablename__
            )
        return self._not_forwarded_schema_ready

    def _ingest_analysis(self, session: Session, incoming: AnalysisIngest) -> dict:
        result = incoming.result
        data = incoming.model_dump(mode="json")
        fingerprint = _fingerprint(data)
        analysis_id = str(result.metadata.analysis_id)
        request_id = str(result.input.context.request_id)
        input_id = str(result.input.input_id)
        context = result.input.context
        self._lock(session, "request", request_id)
        # The original ingestion API can also populate a pre-0003 database during an upgrade.
        if not self._browser_schema_ready:
            self._browser_schema_ready = inspect(session.connection()).has_table(
                BrowserObservationRecord.__tablename__
            )
        if self._browser_schema_ready and session.get(BrowserObservationRecord, request_id):
            raise AuditConflict("request_source_conflict")
        if self._has_correlation_schema(session):
            server = session.get(BrowserServerDecision, request_id)
            if server and server.source in ("fixture", *_QWEN_SOURCES):
                raise AuditConflict("request_source_conflict")
        if self._has_difc_schema(session):
            receipt = session.get(DifcDecisionRecord, request_id)
            if (
                receipt
                and analysis_id
                not in (
                    receipt.original_analysis_id,
                    receipt.replacement_analysis_id,
                )
                and not any(
                    body["analysis_id"] == analysis_id
                    for body in receipt.record.get("body_versions", [])
                )
            ):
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
        policy = self.classification_policy
        if self._has_policy_schema(session):
            from security_engine.storage.admin_policies import latest

            managed = latest(session, incoming.scope.organization_id, "classification")
            if managed:
                # A retried ingestion keeps the original historical classification.
                policy = (
                    None
                    if replay
                    else ClassificationPolicy.model_validate_json(json.dumps(managed.document))
                )
        if policy is not None:
            self._save_classification(session, record, classify(result, policy))
        return replay or {"id": analysis_id, "created": True}

    @staticmethod
    def _validate_classification(
        result: ClassificationResult, input_id: str, status: str, text_length: int, statements: dict
    ) -> dict:
        if input_id != str(result.input_id) or status != result.analysis_status.value:
            raise AuditConflict("classification_analysis_mismatch")
        predicates = {}
        for evidence in result.evidence:
            if any(span.end > text_length for span in evidence.source_spans):
                raise AuditConflict("classification_span_outside_input")
            if evidence.kind is EvidenceKind.STATEMENT:
                statement = statements.get(str(evidence.statement_id))
                spans = [span.model_dump(mode="json") for span in evidence.source_spans]
                if statement is None or spans != statement["source_spans"]:
                    raise AuditConflict("classification_statement_mismatch")
                predicates[str(evidence.statement_id)] = statement["predicate"]
            if evidence.kind is EvidenceKind.PUBLIC_APPROVAL:
                spans = evidence.source_spans
                if len(spans) != 1 or spans[0].start != 0 or spans[0].end != text_length:
                    raise AuditConflict("classification_public_approval_requires_whole_input")
        return predicates

    @staticmethod
    def _save_classification(
        session: Session, record: AnalysisRecord, result: ClassificationResult
    ) -> dict:
        """Both ingestion paths hold the same analysis lock for this transaction."""
        AdminStore._validate_classification(
            result,
            record.input_id,
            record.status,
            len(record.result["input"]["text"]),
            {item["statement_id"]: item for item in record.result["statements"]},
        )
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

    def ingest_risk_assessment(
        self, result: RiskAssessmentResult, *, pending_observed_at: datetime
    ) -> dict:
        incoming = RiskAssessmentIngest(result=result, pending_observed_at=pending_observed_at)
        result = incoming.result
        binding = result.binding
        current = binding.current
        if current.analysis_id is None:
            raise AuditConflict("risk_assessment_requires_analysis")
        aid = str(current.analysis_id)
        identifier = str(result.assessment_id)
        data = result.model_dump(mode="json")
        fingerprint = _fingerprint([incoming.pending_observed_at.isoformat(), data])
        with self.sessions.begin() as session:
            self._lock(session, "analysis", aid)
            self._lock(session, "risk-assessment", identifier)
            replay = self._replay(
                session.get(RiskAssessmentRecord, identifier), fingerprint, identifier
            )
            if replay is not None:
                return replay
            record = session.get(AnalysisRecord, aid)
            if record is None:
                raise AuditNotFound("analysis_not_found")
            request = session.get(RequestRecord, record.request_id)
            if (
                record.input_id != str(current.input_id)
                or binding.boundary.route.identifier != request.destination_id
                or any(
                    getattr(request, key) != value
                    for key, value in current.scope.model_dump().items()
                )
            ):
                raise AuditConflict("risk_assessment_binding_mismatch")
            analysis = AnalysisResult.model_validate_json(
                json.dumps(record.result, ensure_ascii=False)
            )
            pending = PendingExposure(
                observed_at=incoming.pending_observed_at,
                event_id=current.event_id,
                operation_id=current.operation_id,
                scope=current.scope,
                input=analysis.input,
                analysis=analysis,
            )
            if (
                pending.observed_at > result.evaluated_at
                or pending_content_digest(pending) != binding.current_digest
                or not matches_risk_evidence(result, analysis)
            ):
                raise AuditConflict("risk_assessment_evidence_mismatch")
            session.add(
                RiskAssessmentRecord(
                    assessment_id=identifier,
                    analysis_id=aid,
                    pending_observed_at=incoming.pending_observed_at,
                    evaluated_at=result.evaluated_at.astimezone(UTC),
                    fingerprint=fingerprint,
                    result=data,
                )
            )
        return {"id": identifier, "created": True}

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
            if self._has_difc_schema(session) and session.scalar(
                select(DifcDecisionRecord.request_id).where(
                    or_(
                        DifcDecisionRecord.request_id == request_id,
                        DifcDecisionRecord.decision_id == decision_id,
                    )
                )
            ):
                raise AuditConflict("difc_decision_identity_reserved")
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

    def record_difc_decision(
        self,
        *,
        request_id: UUID,
        decision_id: UUID,
        request_fingerprint: str,
        destination_id: str,
        record: dict,
        original_analysis_id: UUID | None,
        replacement_analysis_id: UUID | None,
        original_text_hash: str,
        replacement_text_hash: str | None,
        analyses: tuple[AnalysisIngest, ...] = (),
        browser_provider: str | None = None,
        body_versions: list[dict] | None = None,
        legacy_mask_fingerprint: str | None = None,
    ) -> None:
        """Commit a policy receipt and its supplied analysis snapshots in one transaction."""
        policy = DifcPolicyRecord.model_validate(record)
        if browser_provider is not None and browser_provider not in BROWSER_PROVIDERS:
            raise AuditConflict("invalid_browser_provider")
        rid, did = str(request_id), str(decision_id)
        original = str(original_analysis_id) if original_analysis_id else None
        replacement = str(replacement_analysis_id) if replacement_analysis_id else None
        replaced = policy.replacement_body_version is not None
        if (
            admin_request_id(policy.request_id) != request_id
            or not destination_id
            or len(destination_id) > 512
        ):
            raise AuditConflict("difc_request_mismatch")
        final_version = policy.replacement_body_version or 1
        if policy.original_body_version != 1 or (replaced and final_version != 2):
            raise AuditConflict("difc_body_version_mismatch")
        hashes = [request_fingerprint, original_text_hash]
        if replacement_text_hash is not None:
            hashes.append(replacement_text_hash)
        if any(not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes):
            raise AuditConflict("difc_invalid_hash")
        if replacement and (not replaced or not original or not replacement_text_hash):
            raise AuditConflict("difc_invalid_replacement_binding")
        if (replaced and not original) or (policy.action == "ALLOW" and (not original or replaced)):
            raise AuditConflict("difc_invalid_analysis_binding")
        if policy.action == "MASK" and not replacement:
            raise AuditConflict("difc_missing_approved_replacement")
        final = replacement if replaced else original
        data = policy.model_dump(mode="json")
        # Retain the old fingerprint shape for v1/v2 receipts, including after upgrade.
        fingerprint = _fingerprint(
            [
                request_fingerprint,
                destination_id,
                did,
                data,
                original,
                replacement,
                original_text_hash,
                replacement_text_hash,
            ]
        )
        bindings = [
            (original, "original", original_text_hash),
            (replacement, "masked", replacement_text_hash),
        ]
        if body_versions is not None:
            public_fields = ("body_version", "analysis_id", "original_grade", "effective_grade")
            fields = {*public_fields, "text_hash"}
            if any(set(body) != fields for body in body_versions):
                raise AuditConflict("difc_invalid_body_binding")
            versions = [body["body_version"] for body in body_versions]
            if (versions and versions != list(range(1, final_version + 1))) or (
                not versions and (original or replaced)
            ):
                raise AuditConflict("difc_body_sequence_mismatch")
            if versions:
                first, last = body_versions[0], body_versions[-1]
                if (
                    first["analysis_id"] != original
                    or first["text_hash"] != original_text_hash
                    or first["original_grade"] != policy.original_grade
                    or first["effective_grade"] != policy.effective_grade
                ):
                    raise AuditConflict("difc_snapshot_mismatch")
                if replaced and (
                    last["analysis_id"] != replacement
                    or last["text_hash"] != replacement_text_hash
                    or last["original_grade"] != policy.replacement_original_grade
                    or last["effective_grade"] != policy.replacement_effective_grade
                ):
                    raise AuditConflict("difc_snapshot_mismatch")
                # Only a verified O -> S mask requirement can lead to a later body.
                if any(
                    (body["original_grade"], body["effective_grade"]) != ("O", "S")
                    for body in body_versions[:-1]
                ):
                    raise AuditConflict("difc_invalid_intermediate_grade")
            bindings = [
                (
                    body["analysis_id"],
                    "original" if body["body_version"] == 1 else "masked",
                    body["text_hash"],
                )
                for body in body_versions
            ]
            identifiers = [key for key, _, _ in bindings if key]
            if len(set(identifiers)) != len(identifiers) or any(
                not re.fullmatch(r"[0-9a-f]{64}", digest) for _, _, digest in bindings
            ):
                raise AuditConflict("difc_invalid_body_binding")
            if any(not key for key, _, _ in bindings[:-1]):
                raise AuditConflict("difc_missing_intermediate_analysis")
            data["body_versions"] = [
                {key: body[key] for key in public_fields} for body in body_versions
            ]
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            self._lock(session, "decision", did)
            stored_decision = session.get(DifcDecisionRecord, rid)
            correlation_schema = self._has_correlation_schema(session)
            binding = session.get(BrowserServerDecision, rid) if correlation_schema else None
            replay = self._replay(stored_decision, fingerprint, rid)
            if binding and (
                not replay or binding.source != "difc" or binding.provider != browser_provider
            ):
                raise AuditConflict("request_source_conflict")
            # The exact request fingerprint covers the original wire destination, so a
            # verified replay may also bind an older receipt at its original timestamp.
            now = stored_decision.created_at if replay else datetime.now(UTC)
            if correlation_schema and browser_provider and binding is None:
                session.add(
                    BrowserServerDecision(
                        request_id=rid,
                        provider=browser_provider,
                        source="difc",
                        action=policy.action,
                        reason_code=policy.reason_code,
                        policy_id=policy.policy_id,
                        fingerprint=fingerprint,
                        created_at=now,
                    )
                )
            if replay:
                return
            # A process running the former multi-pass policy might have reserved this
            # identifier before crashing. Keep its original proof immutable on upgrade.
            if inspect(session.connection()).has_table(DifcMaskAttempt.__tablename__):
                reservations = session.scalars(
                    select(DifcMaskAttempt).where(DifcMaskAttempt.request_id == rid)
                )
                if any(
                    row.ordinal != 1 or row.fingerprint != legacy_mask_fingerprint
                    for row in reservations
                ):
                    raise AuditConflict("difc_mask_attempt_conflict")
            if session.get(BrowserObservationRecord, rid):
                raise AuditConflict("request_source_conflict")
            if session.scalar(
                select(DecisionRecord.decision_id).where(
                    or_(DecisionRecord.request_id == rid, DecisionRecord.decision_id == did)
                )
            ) or session.scalar(
                select(DifcDecisionRecord.request_id).where(DifcDecisionRecord.decision_id == did)
            ):
                raise AuditConflict("difc_decision_identity_reserved")
            for snapshot in analyses:
                snapshot = AnalysisIngest.model_validate(snapshot)
                if (
                    snapshot.result.input.context.request_id != request_id
                    or (
                        str(snapshot.result.metadata.analysis_id),
                        snapshot.variant,
                        text_digest(snapshot.result.input.text),
                    )
                    not in bindings
                ):
                    raise AuditConflict("difc_snapshot_mismatch")
                self._ingest_analysis(session, snapshot)
            request = session.get(RequestRecord, rid)
            if request is not None and (request.destination_id != destination_id or not original):
                raise AuditConflict("difc_request_scope_mismatch")
            for analysis_id, variant, digest in bindings:
                if analysis_id is None:
                    continue
                row = session.get(AnalysisRecord, analysis_id)
                if row is None or (row.request_id, row.variant, row.text_hash) != (
                    rid,
                    variant,
                    digest,
                ):
                    raise AuditConflict("difc_analysis_binding_mismatch")
            if replacement and original_text_hash == replacement_text_hash:
                raise AuditConflict("difc_identical_replacement")
            session.add(
                DifcDecisionRecord(
                    request_id=rid,
                    decision_id=did,
                    destination_id=destination_id,
                    created_at=now,
                    original_analysis_id=original,
                    replacement_analysis_id=replacement,
                    record=data,
                    fingerprint=fingerprint,
                )
            )
            if final:
                session.add(
                    DecisionRecord(
                        request_id=rid,
                        decision_id=did,
                        analysis_id=final,
                        created_at=now,
                        original_grade=policy.original_grade,
                        effective_grade=policy.effective_grade,
                        reason_code=policy.reason_code,
                        action=policy.action,
                        policy_version=policy.policy_id,
                        fingerprint=fingerprint,
                    )
                )

    def ingest_web_proxy_event(self, incoming: WebProxyEvent) -> dict:
        request_id = str(incoming.request_id)
        fingerprint = _fingerprint(incoming.model_dump(mode="json"))
        with self.sessions.begin() as session:
            self._lock(session, "request", request_id)
            server = session.get(BrowserServerDecision, request_id)
            if server is None:
                raise AuditNotFound("browser_decision_not_found")
            if (
                server.source not in ("fixture", *_QWEN_SOURCES)
                or server.provider != incoming.provider
            ):
                raise AuditConflict("web_proxy_decision_mismatch")
            if server.action in ("BLOCK", "HOLD") and incoming.outcome != "NOT_FORWARDED":
                raise AuditConflict("blocked_decision_cannot_claim_forwarding")
            replay = self._replay(
                session.get(WebProxyEventRecord, request_id), fingerprint, request_id
            )
            if replay is not None:
                return replay
            session.add(
                WebProxyEventRecord(
                    request_id=request_id,
                    outcome=incoming.outcome,
                    upstream_status=incoming.upstream_status,
                    observed_at=incoming.observed_at,
                    fingerprint=fingerprint,
                )
            )
        return {"id": request_id, "created": True}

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
            has_receipt_events = self._has_not_forwarded_schema(session)
            if has_receipt_events:
                replay = self._replay(
                    session.get(DifcNotForwardedRecord, event_id), fingerprint, event_id
                )
                if replay is not None:
                    return replay
                previous = session.scalar(
                    select(DifcNotForwardedRecord).where(
                        DifcNotForwardedRecord.attempt_id == attempt_id
                    )
                )
                if previous:
                    if previous.request_id != request_id:
                        raise AuditConflict("attempt_identity_conflict")
                    raise AuditConflict("attempt_already_finalized")
            request = session.get(RequestRecord, request_id)
            if request is None:
                receipt = (
                    session.get(DifcDecisionRecord, request_id) if has_receipt_events else None
                )
                if receipt is None:
                    raise AuditNotFound("request_not_found")
                if incoming.decision_id is None or str(incoming.decision_id) != receipt.decision_id:
                    raise AuditConflict("transmission_decision_request_mismatch")
                if receipt.record["action"] not in {"HOLD", "BLOCK"}:
                    raise AuditConflict("receipt_requires_non_forwarding_decision")
                if incoming.outcome != "NOT_FORWARDED":
                    raise AuditConflict("blocked_decision_cannot_claim_forwarding")
                if session.scalar(
                    select(TransmissionRecord.event_id)
                    .where(TransmissionRecord.attempt_id == attempt_id)
                    .limit(1)
                ):
                    raise AuditConflict("attempt_identity_conflict")
                session.add(
                    DifcNotForwardedRecord(
                        event_id=event_id,
                        attempt_id=attempt_id,
                        request_id=request_id,
                        observed_at=incoming.observed_at,
                        recorded_at=datetime.now(UTC),
                        fingerprint=fingerprint,
                    )
                )
                return {"id": event_id, "created": True}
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

    def claim_gemini_analysis(self, request_id: UUID | str, model: str, prompt: str) -> str | None:
        """Reserve one analysis attempt for a browser request whose fixture receipt was saved."""
        rid = str(admin_request_id(str(request_id)))
        if not model.strip() or len(model) > 128:
            raise AuditConflict("invalid_model_name")
        digest = text_digest(prompt)
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            receipt = session.get(BrowserServerDecision, rid)
            if (
                not receipt
                or receipt.provider != "gemini.google.com"
                or receipt.source != "fixture"
            ):
                raise AuditConflict("gemini_receipt_required")
            row = session.get(GeminiAnalysisRecord, rid)
            now = datetime.now(UTC)
            if row:
                if row.prompt_digest != digest:
                    raise AuditConflict("gemini_input_conflict")
                if row.status == "completed" or (
                    row.status == "pending" and not _gemini_lease_expired(row, now)
                ):
                    return None
            else:
                row = GeminiAnalysisRecord(request_id=rid, prompt_digest=digest)
                session.add(row)
            token = str(uuid4())
            row.job_token = token
            row.model = model
            row.updated_at = now
            row.status = "pending"
            row.error_code = None
            row.evidence = None
            return token

    def finish_gemini_analysis(
        self,
        request_id: UUID | str,
        token: str,
        analysis: AnalysisResult,
        classification: ClassificationResult,
    ) -> None:
        """Retain rule evidence without persisting the original input or model output."""
        rid = str(admin_request_id(str(request_id)))
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            row = session.get(GeminiAnalysisRecord, rid)
            if row is None or row.job_token != token or row.status != "pending":
                return
            now = datetime.now(UTC)
            if _gemini_lease_expired(row, now):
                row.status = "failed"
                row.error_code = "analysis_interrupted"
                row.updated_at = now
                return
            row.evidence = self._qwen_evidence(
                rid, row.prompt_digest, analysis, classification, "gemini.google.com"
            )
            row.status = "completed"
            row.updated_at = now

    @staticmethod
    def _qwen_evidence(
        rid: str,
        digest: str,
        analysis: AnalysisResult,
        classification: ClassificationResult,
        provider: str,
    ) -> dict:
        if (
            str(analysis.input.context.request_id) != rid
            or analysis.input.context.direction is not InputDirection.INPUT
            or analysis.input.context.destination_id != provider
            or text_digest(analysis.input.text) != digest
            or analysis.metadata.analysis_id != classification.analysis_id
        ):
            raise AuditConflict("gemini_analysis_mismatch")
        predicates = AdminStore._validate_classification(
            classification,
            str(analysis.input.input_id),
            analysis.status.value,
            len(analysis.input.text),
            {str(item.statement_id): item.model_dump(mode="json") for item in analysis.statements},
        )
        return {
            "analyzer_version": analysis.metadata.analyzer_version,
            "classification": classification.model_dump(mode="json"),
            "predicates": predicates,
        }

    @staticmethod
    def _qwen_verdict_replay(
        session: Session, rid: str, fingerprint: str, prompt: str | None, provider: str
    ) -> DecisionResponse | None:
        receipt = session.get(BrowserServerDecision, rid)
        if receipt is None:
            return None
        if (
            receipt.provider != provider
            or receipt.source not in _QWEN_SOURCES
            or (receipt.source == "gemini_qwen" and provider != "gemini.google.com")
            or receipt.fingerprint != fingerprint
        ):
            raise AuditConflict("identifier_content_conflict")
        row = session.get(GeminiAnalysisRecord, rid)
        if row is None or row.status not in ("completed", "failed"):
            raise AuditConflict("gemini_verdict_evidence_missing")
        if prompt is not None and text_digest(prompt) != row.prompt_digest:
            raise AuditConflict("gemini_input_conflict")
        if receipt.action in ("ALLOW", "MASK"):
            # A stored approval documents a past attempt. Its authority may have expired or
            # been revoked; a later send gesture needs a new request and a fresh decision.
            return DecisionResponse(action="HOLD", reason_code="qwen_fresh_request_required")
        return DecisionResponse(action=receipt.action, reason_code=receipt.reason_code)

    def gemini_enforcement_replay(
        self,
        request_id: str | UUID,
        request_fingerprint: str,
        *,
        prompt: str | None = None,
        provider: str = "gemini.google.com",
    ) -> DecisionResponse | None:
        if provider not in BROWSER_PROVIDERS:
            raise AuditConflict("invalid_browser_provider")
        rid = str(admin_request_id(str(request_id)))
        with self.sessions() as session:
            return self._qwen_verdict_replay(session, rid, request_fingerprint, prompt, provider)

    def record_gemini_enforcement(
        self,
        *,
        request_id: str | UUID,
        request_fingerprint: str,
        model: str,
        response: DecisionResponse,
        prompt_digest: str,
        provider: str = "gemini.google.com",
        prompt: str | None = None,
        analysis: AnalysisResult | None = None,
        classification: ClassificationResult | None = None,
        error_code: str | None = None,
        replacement_analysis: AnalysisResult | None = None,
        replacement_classification: ClassificationResult | None = None,
        replacement_error_code: str | None = None,
        processing_ms: int | None = None,
        reviewed_original_grade: str | None = None,
        effective_grade: str | None = None,
        replacement_effective_grade: str | None = None,
        risk_analysis_ids: tuple[str, ...] = (),
        mask_spans: tuple[tuple[int, int], ...] = (),
        observation_grant: str | None = None,
    ) -> DecisionResponse:
        """Commit the destination-bound Qwen decision and its redacted evidence atomically."""
        if provider not in BROWSER_PROVIDERS:
            raise AuditConflict("invalid_browser_provider")
        rid = str(admin_request_id(str(request_id)))
        if processing_ms is not None and (type(processing_ms) is not int or processing_ms < 0):
            raise AuditConflict("invalid_processing_time")
        if (
            not re.fullmatch(r"[a-f0-9]{64}", request_fingerprint)
            or not re.fullmatch(r"[a-f0-9]{64}", prompt_digest)
            or not model.strip()
            or len(model) > 128
        ):
            raise AuditConflict("invalid_browser_server_receipt")
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            original = prompt
            if original is None and analysis is not None:
                original = analysis.input.text
            if original is not None and text_digest(original) != prompt_digest:
                raise AuditConflict("gemini_input_conflict")
            replay = self._qwen_verdict_replay(
                session, rid, request_fingerprint, original, provider
            )
            if replay is not None:
                return replay
            if (
                session.get(RequestRecord, rid)
                or session.get(DifcDecisionRecord, rid)
                or session.get(BrowserObservationRecord, rid)
            ):
                raise AuditConflict("request_source_conflict")
            now = datetime.now(UTC)
            evidence = {}
            if error_code is not None:
                if (
                    error_code not in _GEMINI_FAILURES
                    or response.action != "HOLD"
                    or analysis is not None
                    or classification is not None
                ):
                    raise AuditConflict("invalid_gemini_analysis_failure")
            else:
                if analysis is None or classification is None:
                    raise AuditConflict("gemini_verdict_evidence_missing")
                evidence = self._qwen_evidence(
                    rid, prompt_digest, analysis, classification, provider
                )
                if response.action in ("ALLOW", "MASK"):
                    confirmed_original = reviewed_original_grade or classification.recommended_grade
                    if confirmed_original != "O" or not can_review_classification(classification):
                        raise AuditConflict("unsupported_gemini_verdict")
                if response.action == "ALLOW" and (
                    effective_grade != "O"
                    or len(risk_analysis_ids) != 1
                    or (response.reason_code == "qwen_unclassified_reviewed")
                    != (classification.recommended_grade is None)
                ):
                    raise AuditConflict("unsupported_gemini_verdict")
            if (
                reviewed_original_grade not in (None, "C", "S", "O")
                or (reviewed_original_grade is not None and not risk_analysis_ids)
                or effective_grade not in (None, "C", "S", "O")
                or replacement_effective_grade not in (None, "C", "S", "O")
                or len(risk_analysis_ids) > 2
                or len(set(risk_analysis_ids)) != len(risk_analysis_ids)
                or (
                    risk_analysis_ids
                    and (
                        analysis is None
                        or risk_analysis_ids[0] != str(analysis.metadata.analysis_id)
                    )
                )
                or (
                    len(risk_analysis_ids) == 2
                    and (
                        replacement_analysis is None
                        or risk_analysis_ids[1] != str(replacement_analysis.metadata.analysis_id)
                    )
                )
            ):
                raise AuditConflict("invalid_combination_review")
            if processing_ms is not None:
                evidence["processing_ms"] = processing_ms
            if risk_analysis_ids or effective_grade or replacement_effective_grade or mask_spans:
                evidence["combination_review"] = {
                    "effective_grade": effective_grade,
                    "replacement_effective_grade": replacement_effective_grade,
                    "risk_analysis_ids": list(risk_analysis_ids),
                    "mask_spans": [list(span) for span in mask_spans],
                }
                if reviewed_original_grade is not None:
                    evidence["combination_review"]["reviewed_original_grade"] = (
                        reviewed_original_grade
                    )
            reviewed_mask = None
            if mask_spans:
                if analysis is None:
                    raise AuditConflict("gemini_verdict_evidence_missing")
                reviewed_mask = _gemini_mask_from_spans(analysis.input.text, mask_spans)
            if replacement_error_code is not None:
                if (
                    replacement_error_code not in _GEMINI_FAILURES
                    or response.action != "HOLD"
                    or replacement_analysis is not None
                    or replacement_classification is not None
                ):
                    raise AuditConflict("invalid_gemini_analysis_failure")
                evidence["replacement_analysis"] = {
                    "updated_at": _iso(now),
                    "model": model,
                    "status": "failed",
                    "error_code": replacement_error_code,
                    "analyzer_version": None,
                    "classification": None,
                    "predicates": {},
                }
            elif replacement_analysis is not None or replacement_classification is not None:
                if (
                    reviewed_mask is None
                    or replacement_analysis is None
                    or replacement_classification is None
                    or replacement_analysis.input.input_id == analysis.input.input_id
                    or replacement_analysis.metadata.analysis_id == analysis.metadata.analysis_id
                ):
                    raise AuditConflict("gemini_replacement_mismatch")
                evidence["replacement_digest"] = text_digest(reviewed_mask)
                evidence["replacement_analysis"] = {
                    **self._qwen_evidence(
                        rid,
                        evidence["replacement_digest"],
                        replacement_analysis,
                        replacement_classification,
                        provider,
                    ),
                    "updated_at": _iso(now),
                    "model": model,
                    "status": "completed",
                    "error_code": None,
                }
            if response.action == "MASK" and (
                effective_grade != "S"
                or replacement_effective_grade != "O"
                or len(risk_analysis_ids) != 2
                or replacement_classification is None
                or not can_review_classification(replacement_classification)
                or reviewed_mask != response.masked_prompt
            ):
                raise AuditConflict("unsupported_gemini_verdict")
            session.add(
                BrowserServerDecision(
                    request_id=rid,
                    provider=provider,
                    source="browser_qwen",
                    action=response.action,
                    reason_code=response.reason_code,
                    policy_id="browser-qwen-egress-v1",
                    fingerprint=request_fingerprint,
                    created_at=now,
                )
            )
            session.flush()
            session.add(
                GeminiAnalysisRecord(
                    request_id=rid,
                    prompt_digest=prompt_digest,
                    model=model,
                    status="failed" if error_code else "completed",
                    job_token=str(uuid4()),
                    updated_at=now,
                    error_code=error_code,
                    evidence=evidence,
                )
            )
            self._add_observation_grant(session, rid, observation_grant)
        return response

    def fail_gemini_analysis(self, request_id: UUID | str, token: str, reason: str) -> None:
        if reason not in _GEMINI_FAILURES:
            raise AuditConflict("unknown_analysis_failure")
        rid = str(admin_request_id(str(request_id)))
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            row = session.get(GeminiAnalysisRecord, rid)
            if row and row.job_token == token and row.status == "pending":
                row.status = "failed"
                row.error_code = reason
                row.updated_at = datetime.now(UTC)

    def _has_gemini_schema(self, session: Session) -> bool:
        if not self._gemini_schema_ready:
            self._gemini_schema_ready = inspect(session.connection()).has_table(
                GeminiAnalysisRecord.__tablename__
            )
        return self._gemini_schema_ready

    def _gemini_analysis_detail(self, session: Session, request_id: str) -> dict | None:
        if not self._has_gemini_schema(session):
            return None
        row = session.get(GeminiAnalysisRecord, request_id)
        if row is None:
            return None
        interrupted = row.status == "pending" and _gemini_lease_expired(row, datetime.now(UTC))
        evidence = dict(row.evidence or {})
        evidence.pop("replacement_digest", None)
        return {
            "model": row.model,
            "updated_at": _iso(row.updated_at),
            "status": "failed" if interrupted else row.status,
            "error_code": "analysis_interrupted" if interrupted else row.error_code,
            "analyzer_version": None,
            "classification": None,
            "predicates": {},
            **evidence,
        }

    def record_browser_server_decision(
        self,
        *,
        request_id: str | UUID,
        provider: str,
        action: str,
        reason_code: str,
        policy_id: str,
        request_fingerprint: str,
        observation_grant: str | None = None,
    ) -> dict:
        """Record a synthetic fixture verdict, independently of the extension's observation."""
        if (
            provider not in BROWSER_PROVIDERS
            or action not in {"ALLOW", "MASK", "BLOCK", "HOLD"}
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", reason_code)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", policy_id)
            or not re.fullmatch(r"[a-f0-9]{64}", request_fingerprint)
        ):
            raise AuditConflict("invalid_browser_server_receipt")
        rid = str(admin_request_id(str(request_id)))
        fingerprint = _fingerprint([request_fingerprint, provider, action, reason_code, policy_id])
        with self.sessions.begin() as session:
            self._lock(session, "request", rid)
            if (
                session.get(RequestRecord, rid)
                or session.get(DifcDecisionRecord, rid)
                or session.get(BrowserObservationRecord, rid)
            ):
                raise AuditConflict("request_source_conflict")
            replay = self._replay(session.get(BrowserServerDecision, rid), fingerprint, rid)
            if replay:
                return replay
            session.add(
                BrowserServerDecision(
                    request_id=rid,
                    provider=provider,
                    source="fixture",
                    action=action,
                    reason_code=reason_code,
                    policy_id=policy_id,
                    fingerprint=fingerprint,
                    created_at=datetime.now(UTC),
                )
            )
            self._add_observation_grant(session, rid, observation_grant)
        return {"id": rid, "created": True}

    def ingest_browser_observation(
        self, record: BrowserObservation, *, grant_digest: str | None = None
    ) -> dict:
        identifier = str(record.request_id)
        decision_request_id = (
            str(record.decision_request_id) if record.decision_request_id else None
        )
        original_id = (
            str(record.original_decision_request_id)
            if record.original_decision_request_id
            else None
        )
        with self.sessions.begin() as session:
            if grant_digest is not None:
                if not decision_request_id or not self._has_grant_schema(session):
                    raise InvalidObservationGrant
                self._lock(session, "browser-observation-grant", decision_request_id)
                grant = session.get(BrowserObservationGrant, decision_request_id)
                decision = session.get(BrowserServerDecision, decision_request_id)
                if (
                    grant is None
                    or not hmac.compare_digest(grant.digest, grant_digest)
                    or decision is None
                    or decision.provider != record.provider
                    or _utc(decision.created_at) + timedelta(days=7) <= datetime.now(UTC)
                ):
                    raise InvalidObservationGrant
                if grant.observation_id not in (None, identifier):
                    raise AuditConflict("observation_already_reported")
                grant.observation_id = identifier
            self._lock(session, "request", identifier)
            correlation_schema = self._has_correlation_schema(session)
            if (
                session.get(RequestRecord, identifier)
                or (self._has_difc_schema(session) and session.get(DifcDecisionRecord, identifier))
                or (correlation_schema and session.get(BrowserServerDecision, identifier))
            ):
                raise AuditConflict("request_source_conflict")
            existing = session.get(BrowserObservationRecord, identifier)
            if existing:
                link = session.get(BrowserDecisionLink, identifier) if correlation_schema else None
                original = None
                if self._has_notice_schema(session):
                    original = session.scalar(
                        select(BrowserNoticeLink.original_decision_request_id).where(
                            BrowserNoticeLink.notice_observation_id == identifier
                        )
                    )
                if (
                    existing.provider,
                    existing.reason,
                    _iso(existing.observed_at),
                    link.decision_request_id if link else None,
                    original,
                ) != (
                    record.provider,
                    record.reason,
                    _iso(record.observed_at),
                    decision_request_id,
                    original_id,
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
            if decision_request_id:
                session.flush()
                session.add(
                    BrowserDecisionLink(
                        observation_id=identifier, decision_request_id=decision_request_id
                    )
                )
                if original_id:
                    self._record_notice_link(
                        session, original_id, decision_request_id, identifier, record.provider
                    )
        return {"id": identifier, "created": True}

    def _record_notice_link(
        self, session: Session, original_id: str, notice_id: str, observation_id: str, provider: str
    ) -> None:
        if not self._has_notice_schema(session):
            raise AuditConflict("browser_notice_schema_upgrade_required")
        pair = sorted((original_id, notice_id))
        for rid in pair:
            self._lock(session, "browser-notice-pair", rid)
        original = session.get(BrowserServerDecision, original_id)
        notice = session.get(BrowserServerDecision, notice_id)
        if original and (original.action != "BLOCK" or original.provider != provider):
            raise AuditConflict("invalid_notice_original")
        if notice and notice.provider != provider:
            raise AuditConflict("invalid_notice_destination")
        already_used = session.scalar(
            select(BrowserNoticeLink).where(
                or_(
                    BrowserNoticeLink.original_decision_request_id.in_(pair),
                    BrowserNoticeLink.notice_decision_request_id.in_(pair),
                )
            )
        )
        if already_used:
            raise AuditConflict("browser_notice_pair_conflict")
        session.add(
            BrowserNoticeLink(
                original_decision_request_id=original_id,
                notice_decision_request_id=notice_id,
                notice_observation_id=observation_id,
            )
        )

    @staticmethod
    def _base_summary_query(has_receipt_events: bool):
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
        difc = DifcDecisionRecord
        policy = difc.record
        recorded_grade = (
            select(ClassificationRecord.result["recommended_grade"].as_string())
            .join(AnalysisRecord, AnalysisRecord.analysis_id == ClassificationRecord.analysis_id)
            .where(
                AnalysisRecord.request_id == RequestRecord.request_id,
                AnalysisRecord.variant == "original",
            )
            .order_by(
                ClassificationRecord.recorded_at.desc(),
                ClassificationRecord.analysis_id.desc(),
                ClassificationRecord.policy_id.desc(),
                ClassificationRecord.policy_version.desc(),
            )
            .limit(1)
            .correlate(RequestRecord)
            .scalar_subquery()
        )
        receipt_outcome = literal("PENDING")
        if has_receipt_events:
            observed = (
                select(DifcNotForwardedRecord.event_id)
                .where(DifcNotForwardedRecord.request_id == difc.request_id)
                .exists()
            )
            receipt_outcome = case((observed, "NOT_FORWARDED"), else_="PENDING")
        return (
            select(
                RequestRecord.request_id,
                RequestRecord.created_at,
                RequestRecord.principal_id,
                RequestRecord.session_id,
                RequestRecord.destination_id,
                analysis.c.status.label("analysis_status"),
                func.coalesce(policy["action"].as_string(), decision.c.action, "PENDING").label(
                    "action"
                ),
                func.coalesce(policy["reason_code"].as_string(), decision.c.reason_code).label(
                    "reason_code"
                ),
                func.coalesce(transmission.c.outcome, "PENDING").label("transmission_status"),
                case(
                    (difc.request_id.is_not(None), policy["original_grade"].as_string()),
                    else_=func.coalesce(decision.c.original_grade, recorded_grade),
                ).label("original_grade"),
                case(
                    (difc.request_id.is_not(None), policy["effective_grade"].as_string()),
                    else_=decision.c.effective_grade,
                ).label("effective_grade"),
                case((difc.request_id.is_not(None), "difc"), else_="engine").label("source"),
            )
            .select_from(RequestRecord)
            .outerjoin(difc, difc.request_id == RequestRecord.request_id)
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
                ),
                select(
                    difc.request_id,
                    difc.created_at,
                    literal(None),
                    literal(None),
                    difc.destination_id,
                    literal(None),
                    policy["action"].as_string(),
                    policy["reason_code"].as_string(),
                    receipt_outcome,
                    policy["original_grade"].as_string(),
                    policy["effective_grade"].as_string(),
                    literal("difc"),
                ).where(
                    ~select(RequestRecord.request_id)
                    .where(RequestRecord.request_id == difc.request_id)
                    .exists()
                ),
            )
        )

    @staticmethod
    def _matched_browser_observations():
        browser = BrowserObservationRecord
        link = BrowserDecisionLink
        server = BrowserServerDecision
        return (
            select(browser, link.decision_request_id)
            .join(link, link.observation_id == browser.request_id)
            .join(
                server,
                (server.request_id == link.decision_request_id)
                & (server.provider == browser.provider),
            )
        )

    def _summary_query(self, session: Session):
        base = self._base_summary_query(self._has_not_forwarded_schema(session)).subquery()
        browser = base.c.source == "chrome_extension"
        if not self._has_correlation_schema(session):
            return select(
                base,
                case((browser, base.c.action)).label("browser_action"),
                case((browser, base.c.reason_code)).label("browser_reason"),
                case((browser, base.c.request_id)).label("browser_observation_id"),
                case((base.c.source == "difc", base.c.request_id)).label("decision_request_id"),
                case((browser, base.c.destination_id)).label("browser_provider"),
            )

        server = BrowserServerDecision
        has_gemini = self._has_gemini_schema(session)
        has_web_proxy = self._has_web_proxy_schema(session)
        status = grade = effective = literal(None)
        if has_gemini:
            evidence = GeminiAnalysisRecord.evidence
            status = case(
                (GeminiAnalysisRecord.status == "failed", "failed"),
                else_=evidence["classification"]["analysis_status"].as_string(),
            )
            grade = evidence["classification"]["recommended_grade"].as_string()
            effective = evidence["combination_review"]["effective_grade"].as_string()
        server_rows = select(
            server.request_id,
            server.created_at,
            literal(None),
            literal(None),
            server.provider,
            status,
            server.action,
            server.reason_code,
            func.coalesce(WebProxyEventRecord.outcome, "PENDING")
            if has_web_proxy
            else literal("PENDING"),
            grade,
            effective,
            server.source,
        ).where(server.source.in_(("fixture", *_QWEN_SOURCES)))
        if has_web_proxy:
            server_rows = server_rows.outerjoin(
                WebProxyEventRecord, WebProxyEventRecord.request_id == server.request_id
            )
        if has_gemini:
            server_rows = server_rows.outerjoin(
                GeminiAnalysisRecord,
                (GeminiAnalysisRecord.request_id == server.request_id)
                & server.source.in_(_QWEN_SOURCES),
            )
        subjects = select(base).union_all(server_rows).cte("request_subjects")
        cols = subjects.c
        matched = self._matched_browser_observations().cte("matched_observations")
        latest = select(
            matched,
            func.row_number()
            .over(
                partition_by=matched.c.decision_request_id,
                order_by=(matched.c.observed_at.desc(), matched.c.request_id.desc()),
            )
            .label("rank"),
        ).subquery()
        standalone = cols.source == "chrome_extension"
        link = BrowserDecisionLink
        # A matching observation belongs to the server request; unmatched observations
        # keep their own row even when the claimed decision ID belongs to another host.
        return (
            select(
                *[column for column in cols if column.key != "transmission_status"],
                case(
                    (
                        (cols.transmission_status == "PENDING") & latest.c.request_id.is_not(None),
                        "BROWSER_ONLY",
                    ),
                    else_=cols.transmission_status,
                ).label("transmission_status"),
                case((standalone, cols.action), else_=latest.c.action).label("browser_action"),
                case((standalone, cols.reason_code), else_=latest.c.reason).label("browser_reason"),
                case((standalone, cols.request_id), else_=latest.c.request_id).label(
                    "browser_observation_id"
                ),
                case(
                    (standalone, link.decision_request_id),
                    (cols.source.in_(("difc", "fixture", *_QWEN_SOURCES)), cols.request_id),
                ).label("decision_request_id"),
                case((standalone, cols.destination_id), else_=server.provider).label(
                    "browser_provider"
                ),
            )
            .select_from(subjects)
            .outerjoin(link, standalone & (link.observation_id == cols.request_id))
            .outerjoin(server, server.request_id == cols.request_id)
            .outerjoin(
                latest, (latest.c.decision_request_id == cols.request_id) & (latest.c.rank == 1)
            )
            .where(
                ~(
                    standalone
                    & select(matched.c.request_id)
                    .where(matched.c.request_id == cols.request_id)
                    .exists()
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
        with self.sessions() as session:
            query = self._summary_query(session).subquery()
            statement = self._filter_requests(query, session, q, action, outcome)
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

    def _filter_requests(self, query, session, q, action, outcome):
        statement = select(query)
        if q:
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            fields = (
                "request_id",
                "principal_id",
                "session_id",
                "destination_id",
                "browser_provider",
                "browser_observation_id",
                "decision_request_id",
            )
            clauses = [query.c[name].ilike(f"%{escaped}%", escape="\\") for name in fields]
            if self._has_correlation_schema(session):
                matched = self._matched_browser_observations().subquery()
                clauses.append(
                    select(matched.c.request_id)
                    .where(
                        matched.c.decision_request_id == query.c.request_id,
                        matched.c.request_id.ilike(f"%{escaped}%", escape="\\"),
                    )
                    .exists()
                )
            statement = statement.where(or_(*clauses))
        if action:
            statement = statement.where(query.c.action == action)
        if outcome:
            statement = statement.where(query.c.transmission_status == outcome)
        return statement

    def console_rows(self, day: date | None, q: str = "") -> list[dict]:
        """Read correlated summaries, never prompt bodies, for a Seoul calendar day."""
        with self.sessions() as session:
            base = self._summary_query(session).subquery()
            statement = self._filter_requests(base, session, q, None, None).where(
                base.c.request_id.not_in(SEED_REQUEST_IDS)
            )
            if day is not None:
                start = datetime.combine(day, time.min, timezone(timedelta(hours=9))).astimezone(
                    UTC
                )
                statement = statement.where(
                    base.c.created_at >= start, base.c.created_at < start + timedelta(days=1)
                )
            rows = (
                session.execute(statement.order_by(base.c.created_at.desc(), base.c.request_id))
                .mappings()
                .all()
            )
            risk_ids = set()
            if rows and inspect(session.connection()).has_table(RiskAssessmentRecord.__tablename__):
                latest = (
                    select(
                        AnalysisRecord.request_id,
                        RiskAssessmentRecord.result["risk"].as_string().label("risk"),
                        func.row_number()
                        .over(
                            partition_by=AnalysisRecord.analysis_id,
                            order_by=(
                                RiskAssessmentRecord.evaluated_at.desc(),
                                RiskAssessmentRecord.assessment_id,
                            ),
                        )
                        .label("rank"),
                    )
                    .join(
                        RiskAssessmentRecord,
                        RiskAssessmentRecord.analysis_id == AnalysisRecord.analysis_id,
                    )
                    .where(
                        AnalysisRecord.request_id.in_(
                            statement.with_only_columns(base.c.request_id)
                        )
                    )
                    .subquery()
                )
                risk_ids.update(
                    session.scalars(
                        select(latest.c.request_id).where(
                            latest.c.rank == 1, latest.c.risk.in_(("confirmed", "potential"))
                        )
                    )
                )
        return [
            {
                **row,
                "created_at": _iso(row["created_at"]),
                "combination_risk": row["request_id"] in risk_ids
                or (
                    row["source"] in _QWEN_SOURCES
                    and (
                        row["reason_code"] == "qwen_combination_blocked"
                        or (
                            row["original_grade"] in (None, "O")
                            and row["effective_grade"] in ("C", "S")
                        )
                    )
                ),
            }
            for row in rows
        ]

    def console_detail(self, request_id: UUID) -> dict:
        if str(request_id) in SEED_REQUEST_IDS:
            raise AuditNotFound("request_not_found")
        detail = self.detail(request_id)
        request = detail["request"]
        if request["request_id"] in SEED_REQUEST_IDS:
            raise AuditNotFound("request_not_found")
        history = {}
        with self.sessions() as session:
            for record in detail["analyses"]:
                for assessment in record.get("risk_assessments", []):
                    for finding in assessment["findings"]:
                        proof = finding.get("proof_evidence") or {}
                        for source in proof.get("participants", []):
                            occurrence = source["occurrence"]
                            event_id = occurrence["event_id"]
                            if occurrence["kind"] != "confirmed" or event_id in history:
                                continue
                            event = session.get(TransmissionRecord, event_id)
                            if (
                                not event
                                or not event.verified_delivery
                                or (
                                    event.outcome != "UPSTREAM_RESPONDED"
                                    or event.request_id in SEED_REQUEST_IDS
                                    or event.attempt_id != occurrence["operation_id"]
                                    or event.payload_analysis_id != occurrence["analysis_id"]
                                    or event.payload_text_hash
                                    != source["extent"]["asset"]["content_digest"]
                                )
                            ):
                                continue
                            prior = session.get(AnalysisRecord, event.payload_analysis_id)
                            origin = session.get(RequestRecord, event.request_id)
                            decision = (
                                session.get(DecisionRecord, event.decision_id)
                                if event.decision_id
                                else None
                            )
                            if not (
                                prior
                                and origin
                                and decision
                                and decision.action in ("ALLOW", "MASK")
                                and prior.request_id == origin.request_id == decision.request_id
                                and prior.input_id == occurrence["input_id"]
                                and prior.text_hash == event.payload_text_hash
                                and event.actual_recipient_scope_id == request["recipient_scope_id"]
                                and all(
                                    getattr(origin, key)
                                    == request[key]
                                    == occurrence["scope"].get(key)
                                    for key in (
                                        "organization_id",
                                        "principal_id",
                                        "session_id",
                                        "recipient_scope_id",
                                    )
                                )
                            ):
                                continue
                            history[event_id] = {
                                "request_id": prior.request_id,
                                "analysis_id": prior.analysis_id,
                                "input_id": prior.input_id,
                                "text_hash": prior.text_hash,
                                "text": prior.result["input"]["text"],
                                "observed_at": _iso(event.observed_at),
                                "action": decision.action,
                            }
        return {**detail, "history_sources": history}

    def overview(self) -> dict:
        with self.sessions() as session:
            rows = session.execute(self._summary_query(session)).mappings().all()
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
                row["source"] not in ("chrome_extension", "fixture")
                and row["analysis_status"] != "success"
                for row in rows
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
                        "browser_action",
                        "browser_reason",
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
    def _difc_decision_dict(row: DifcDecisionRecord) -> dict:
        data = row.record
        bodies = data.get("body_versions")
        if bodies is None:
            bodies = []
            if (
                row.original_analysis_id
                or data["original_grade"]
                or data["replacement_body_version"]
            ):
                bodies.append(
                    {
                        "body_version": 1,
                        "analysis_id": row.original_analysis_id,
                        "original_grade": data["original_grade"],
                        "effective_grade": data["effective_grade"],
                    }
                )
            if data["replacement_body_version"]:
                bodies.append(
                    {
                        "body_version": data["replacement_body_version"],
                        "analysis_id": row.replacement_analysis_id,
                        "original_grade": data["replacement_original_grade"],
                        "effective_grade": data["replacement_effective_grade"],
                    }
                )
        return {
            "decision_id": row.decision_id,
            "analysis_id": row.replacement_analysis_id
            if data["replacement_body_version"]
            else row.original_analysis_id,
            "action": data["action"],
            "reason_code": data["reason_code"],
            "policy_version": data["policy_id"],
            "created_at": _iso(row.created_at),
            "original_grade": data["original_grade"],
            "effective_grade": data["effective_grade"],
            "difc": {
                **data,
                "original_analysis_id": row.original_analysis_id,
                "replacement_analysis_id": row.replacement_analysis_id,
                "body_versions": bodies,
            },
        }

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

    def _notice_flow(self, session: Session, rid: str, provider: str) -> dict | None:
        if not self._has_notice_schema(session):
            return None
        pair = session.scalar(
            select(BrowserNoticeLink).where(
                or_(
                    BrowserNoticeLink.original_decision_request_id == rid,
                    BrowserNoticeLink.notice_decision_request_id == rid,
                )
            )
        )
        if pair is None:
            return None
        original = session.get(BrowserServerDecision, pair.original_decision_request_id)
        notice = session.get(BrowserServerDecision, pair.notice_decision_request_id)
        applied_notice = session.get(BrowserObservationRecord, pair.notice_observation_id)
        # A queued browser observation may arrive before a server receipt. Never
        # project another provider's record or manufacture a missing decision.
        if (
            original is None
            or original.action != "BLOCK"
            or original.provider != provider
            or applied_notice.provider != provider
            or (notice and notice.provider != provider)
        ):
            return None
        applied_original = session.scalar(
            select(BrowserObservationRecord)
            .join(BrowserDecisionLink)
            .where(
                BrowserDecisionLink.decision_request_id == original.request_id,
                BrowserObservationRecord.provider == provider,
            )
            .order_by(
                BrowserObservationRecord.observed_at.desc(),
                BrowserObservationRecord.request_id.desc(),
            )
            .limit(1)
        )

        def stage(request_id, server, applied):
            return {
                "request_id": request_id,
                "server_action": server.action if server else None,
                "server_reason": server.reason_code if server else None,
                "browser_action": applied.action if applied else None,
                "browser_reason": applied.reason if applied else None,
            }

        return {
            "original": stage(original.request_id, original, applied_original),
            "notice": stage(pair.notice_decision_request_id, notice, applied_notice),
        }

    def detail(self, request_id: UUID | str) -> dict:
        identifier = str(request_id)
        with self.sessions() as session:
            observation = session.get(BrowserObservationRecord, identifier)
            server = None
            decision_request_id = None
            if self._has_correlation_schema(session):
                if observation:
                    link = session.get(BrowserDecisionLink, identifier)
                    if link:
                        decision_request_id = link.decision_request_id
                        candidate = session.get(BrowserServerDecision, decision_request_id)
                        if candidate and candidate.provider == observation.provider:
                            server = candidate
                            identifier = server.request_id
                else:
                    server = session.get(BrowserServerDecision, identifier)
            request = session.get(RequestRecord, identifier)
            receipt = session.get(DifcDecisionRecord, identifier)
            if not any((request, receipt, server, observation)) and self._has_notice_schema(
                session
            ):
                # A notice may have only a browser receipt. Accept its decision UUID
                # as an alias only after checking every canonical source of requests.
                observation = session.scalar(
                    select(BrowserObservationRecord)
                    .join(BrowserNoticeLink)
                    .where(BrowserNoticeLink.notice_decision_request_id == identifier)
                )
                if observation:
                    decision_request_id = identifier
                    identifier = observation.request_id
            observed = []
            server_decision = None
            if server:
                observed = session.scalars(
                    select(BrowserObservationRecord)
                    .join(
                        BrowserDecisionLink,
                        BrowserDecisionLink.observation_id == BrowserObservationRecord.request_id,
                    )
                    .where(
                        BrowserDecisionLink.decision_request_id == identifier,
                        BrowserObservationRecord.provider == server.provider,
                    )
                    .order_by(
                        BrowserObservationRecord.observed_at, BrowserObservationRecord.request_id
                    )
                ).all()
                decision_request_id = identifier
                server_decision = {
                    "request_id": identifier,
                    "source": server.source,
                    "provider": server.provider,
                    "action": server.action,
                    "reason_code": server.reason_code,
                    "policy_id": server.policy_id,
                    "created_at": _iso(server.created_at),
                }
            elif observation:
                observed = [observation]
            elif receipt:
                server_decision = {
                    "request_id": identifier,
                    "source": "difc",
                    "action": receipt.record["action"],
                    "reason_code": receipt.record["reason_code"],
                    "policy_id": receipt.record["policy_id"],
                    "created_at": _iso(receipt.created_at),
                }
            qwen_analysis = None
            if server and (
                server.source == "browser_qwen"
                or (
                    server.provider == "gemini.google.com"
                    and server.source in ("fixture", "gemini_qwen")
                )
            ):
                qwen_analysis = self._gemini_analysis_detail(session, identifier)
            browser_evidence = {
                "server_decision": server_decision,
                "notice_flow": self._notice_flow(
                    session,
                    decision_request_id,
                    server.provider if server else observation.provider,
                )
                if decision_request_id and (server or observation)
                else None,
                "qwen_analysis": qwen_analysis,
                "gemini_analysis": qwen_analysis
                if server and server.provider == "gemini.google.com"
                else None,
                "browser_observations": [
                    {
                        "observation_id": row.request_id,
                        "decision_request_id": decision_request_id,
                        "provider": row.provider,
                        "observed_at": _iso(row.observed_at),
                        "action": row.action,
                        "reason": row.reason,
                    }
                    for row in observed
                ],
            }
            if request is None:
                if receipt:
                    source, destination, when = "difc", receipt.destination_id, receipt.created_at
                elif server:
                    source, destination, when = server.source, server.provider, server.created_at
                elif observation:
                    source, destination, when = (
                        "chrome_extension",
                        observation.provider,
                        observation.observed_at,
                    )
                    browser_evidence["browser_decision"] = {
                        "action": observation.action,
                        "reason": observation.reason,
                    }
                else:
                    raise AuditNotFound("request_not_found")
                receipt_events = []
                exposure_issues = ["history_unverified", "unverified_scope"] if receipt else []
                uncertain_count = 0
                if server and self._has_web_proxy_schema(session):
                    event = session.get(WebProxyEventRecord, identifier)
                    if event is not None:
                        if event.outcome != "NOT_FORWARDED":
                            uncertain_count = 1
                            exposure_issues = ["delivery_unverified", "unverified_scope"]
                        receipt_events.append(
                            {
                                "source": "web_proxy",
                                "event_id": str(
                                    uuid5(NAMESPACE_URL, f"n2sf:web-proxy:event:{identifier}")
                                ),
                                "attempt_id": identifier,
                                "request_id": identifier,
                                "decision_id": None,
                                "observed_at": _iso(event.observed_at),
                                "outcome": event.outcome,
                                "payload_analysis_id": None,
                                "payload_text_hash": None,
                                "upstream_status": event.upstream_status,
                                "actual_recipient_scope_id": None,
                                "verified_delivery": False,
                            }
                        )
                if receipt and self._has_not_forwarded_schema(session):
                    for row in session.scalars(
                        select(DifcNotForwardedRecord)
                        .where(DifcNotForwardedRecord.request_id == identifier)
                        .order_by(
                            DifcNotForwardedRecord.recorded_at, DifcNotForwardedRecord.event_id
                        )
                    ):
                        receipt_events.append(
                            {
                                "event_id": row.event_id,
                                "attempt_id": row.attempt_id,
                                "request_id": row.request_id,
                                "decision_id": receipt.decision_id,
                                "observed_at": _iso(row.observed_at),
                                "outcome": "NOT_FORWARDED",
                                "payload_analysis_id": None,
                                "payload_text_hash": None,
                                "upstream_status": None,
                                "actual_recipient_scope_id": None,
                                "verified_delivery": False,
                            }
                        )
                return {
                    **browser_evidence,
                    "request": {
                        "request_id": identifier,
                        "destination_id": destination,
                        "created_at": _iso(when),
                        "principal_id": None,
                        "session_id": None,
                        "recipient_scope_id": None,
                        "organization_id": None,
                    },
                    "source": source,
                    "analyses": [],
                    "decisions": [self._difc_decision_dict(receipt)] if receipt else [],
                    "transmission_events": receipt_events,
                    "exposure": {
                        "confirmed": 0,
                        "uncertain": uncertain_count,
                        "issues": exposure_issues,
                    },
                }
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
            risks = defaultdict(list)
            if not self._risk_schema_ready:
                self._risk_schema_ready = inspect(session.connection()).has_table(
                    RiskAssessmentRecord.__tablename__
                )
            if self._risk_schema_ready:
                for row in session.scalars(
                    select(RiskAssessmentRecord)
                    .join(AnalysisRecord)
                    .where(AnalysisRecord.request_id == identifier)
                    .order_by(
                        RiskAssessmentRecord.evaluated_at.desc(), RiskAssessmentRecord.assessment_id
                    )
                ):
                    risks[row.analysis_id].append(row.result)
            decisions = session.scalars(
                select(DecisionRecord)
                .where(DecisionRecord.request_id == identifier)
                .order_by(DecisionRecord.created_at)
            ).all()
            decision_details = [
                self._decision_dict(row)
                for row in decisions
                if receipt is None or row.decision_id != receipt.decision_id
            ]
            if receipt:
                decision_details.append(self._difc_decision_dict(receipt))
                decision_details.sort(key=lambda item: (item["created_at"], item["decision_id"]))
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
                **browser_evidence,
                "source": "difc" if receipt else "engine",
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
                        "risk_assessments": risks[row.analysis_id],
                    }
                    for row in analyses
                ],
                "decisions": decision_details,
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
