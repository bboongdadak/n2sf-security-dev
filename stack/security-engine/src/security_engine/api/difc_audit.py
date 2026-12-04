"""Bind the team's DIFC decision callbacks to the administrative audit database."""

import json
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import FastAPI

from api.main import create_app
from policy.decisions import DESTINATIONS
from policy.mask_attempts import MAX_MASK_ATTEMPTS
from schemas.decisions import BoundAnalysis, DecisionRecord, DecisionRequest, RequestContext
from security_engine.api.admin_models import BROWSER_PROVIDERS, AnalysisIngest
from security_engine.storage.admin import AdminStore, admin_request_id, text_digest

__all__ = ["admin_decision_id", "admin_request_id", "create_audited_difc_app"]

ContextProvider = Callable[[DecisionRequest], RequestContext | None]
BROWSER_ORIGINS = {f"https://{provider}": provider for provider in BROWSER_PROVIDERS}
type AnalysisObservation = (
    tuple[BoundAnalysis, AnalysisIngest] | AnalysisIngest | BoundAnalysis | None
)
AnalysisProvider = Callable[[DecisionRequest, int, str], AnalysisObservation]


def admin_decision_id(raw_request_id: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"n2sf:difc:decision:{admin_request_id(raw_request_id)}")


def _digest(value: object) -> str:
    return text_digest(json.dumps(value, sort_keys=True, separators=(",", ":")))


@dataclass
class _Evaluation:
    request: DecisionRequest
    destination_id: str
    context: RequestContext | None = None
    snapshots: dict[int, AnalysisIngest] = field(default_factory=dict)
    evidence_hashes: dict[int, str] = field(default_factory=dict)
    body_hashes: dict[int, str] = field(default_factory=dict)
    grades: dict[int, tuple[str | None, str | None]] = field(default_factory=dict)
    reservations: dict[int, str] = field(default_factory=dict)

    def fingerprint(self) -> str:
        authority = None
        if self.context is not None:
            authority = self.context.model_dump(mode="json", exclude={"permissions"})
            permissions = self.context.permissions
            authority["permissions"] = sorted(permissions) if permissions is not None else None
        return _digest([self.request.model_dump(mode="json"), authority, self.evidence_hashes])

    def accepts_original_snapshot(self, prompt: str, snapshot: AnalysisIngest) -> bool:
        context = self.context
        source = snapshot.result.input
        return (
            context is not None
            and snapshot.variant == "original"
            and snapshot.scope.principal_id == context.principal_id
            and snapshot.scope.session_id == context.session_id
            and source.context.request_id == admin_request_id(self.request.request_id)
            and source.context.destination_id == self.destination_id
            and source.text == prompt == self.request.prompt
        )

    def accepts_restricted_original(self, version: int, prompt: str, bound: BoundAnalysis) -> bool:
        context = self.context
        result = bound.result
        grade = bound.confirmed_original_grade
        return (
            context is not None
            and version == bound.body_version == 1
            and prompt == bound.prompt == self.request.prompt
            and grade in ("C", "S")
            and result.classification.original_grade == grade
            and result.classification.effective_grade is None
            and result.combination_risk is None
            and not bound.mask_targets
            and result.request_id == context.request_id == self.request.request_id
            and result.principal_id == context.principal_id
            and result.session_id == context.session_id
            and result.destination_id == self.destination_id
            and result.direction == "input"
        )

    def accept(
        self, version: int, prompt: str, bound: BoundAnalysis, snapshot: AnalysisIngest
    ) -> bool:
        """Only attach evidence for the exact body and recipient checked by DIFC."""
        result = bound.result
        audit = snapshot.result
        context = self.context
        if context is None or not 1 <= version <= MAX_MASK_ATTEMPTS + 1:
            return False
        if (
            bound.body_version != version
            or bound.prompt != prompt
            or result.request_id != self.request.request_id
            or result.principal_id != context.principal_id
            or result.session_id != context.session_id
            or result.destination_id != self.destination_id
            or result.direction != "input"
            or snapshot.variant != ("original" if version == 1 else "masked")
            or audit.input.context.request_id != admin_request_id(self.request.request_id)
            or audit.input.context.destination_id != self.destination_id
            or snapshot.scope.principal_id != context.principal_id
            or snapshot.scope.session_id != context.session_id
            or audit.input.text != prompt
            or audit.status.value != result.analysis_status
        ):
            return False
        try:
            same_analysis = UUID(result.analysis_id) == audit.metadata.analysis_id
        except ValueError:
            return False
        if not same_analysis:
            return False
        if version == 1:
            return prompt == self.request.prompt
        return version - 1 in self.snapshots and all(
            prior.scope == snapshot.scope
            and prior.result.input.text != prompt
            and prior.result.input.input_id != audit.input.input_id
            and prior.result.metadata.analysis_id != audit.metadata.analysis_id
            for prior in self.snapshots.values()
        )


def create_audited_difc_app(
    store: AdminStore,
    *,
    resolve_context: ContextProvider | None = None,
    analyze: AnalysisProvider | None = None,
    allow_original_mask: bool = False,
) -> FastAPI:
    """Create POST /decisions with trusted providers and a mandatory, atomic audit sink.

    Providers must bind stable analysis/input identifiers to immutable input snapshots
    across retries. A missing provider leaves the decision to DIFC's normal HOLD policy.
    An original AnalysisIngest returned alone records a snapshot without supplying
    classification or combination evidence to the decision policy.
    A stand-alone BoundAnalysis is accepted only for a bound C/S original that
    can be blocked without persisting its source or extraction.
    """
    # The upstream sync route invokes all three callbacks in the same FastAPI call context.
    current: ContextVar[_Evaluation] = ContextVar("difc_audit_evaluation")

    def get_context(request: DecisionRequest) -> RequestContext | None:
        destination = DESTINATIONS.get(request.destination)
        run = _Evaluation(request, destination[0] if destination else "unrecognized")
        current.set(run)
        if resolve_context is not None:
            context = resolve_context(request)
            if isinstance(context, RequestContext):
                run.context = context
        return run.context

    def get_analysis(request: DecisionRequest, version: int, prompt: str) -> BoundAnalysis | None:
        run = current.get()
        # Even when the provider fails, retain the version that actually reached analysis.
        run.body_hashes[version] = text_digest(prompt)
        if analyze is None or run.request is not request:
            return None
        pair = analyze(request, version, prompt)
        if pair is None:
            return None
        if isinstance(pair, BoundAnalysis):
            if not run.accepts_restricted_original(version, prompt, pair):
                return None
            run.evidence_hashes[version] = _digest(pair.model_dump(mode="json"))
            return pair
        if isinstance(pair, AnalysisIngest):
            bound, snapshot = None, pair
            if version != 1 or not run.accepts_original_snapshot(prompt, snapshot):
                return None
        else:
            bound, snapshot = pair
            if not isinstance(bound, BoundAnalysis) or not isinstance(snapshot, AnalysisIngest):
                return None
            if not run.accept(version, prompt, bound, snapshot):
                return None
        # A retry may be observed at a new local time; authority, grades, mask targets,
        # scope, identities, and all content of the analysis must still be identical.
        audit_data = snapshot.model_dump(
            mode="json", exclude={"result": {"input": {"context": {"received_at"}}}}
        )
        run.evidence_hashes[version] = _digest(
            [bound.model_dump(mode="json") if bound is not None else None, audit_data]
        )
        run.snapshots[version] = snapshot
        if bound is not None:
            classification = bound.result.classification
            run.grades[version] = (classification.original_grade, classification.effective_grade)
        return bound

    def reserve(raw_request_id: str) -> int:
        run = current.get()
        version = max(run.body_hashes)
        if raw_request_id != run.request.request_id or version not in run.snapshots:
            raise ValueError("unbound_mask_attempt")
        fingerprint = run.fingerprint()
        ordinal = store.reserve_difc_mask_attempt(
            admin_request_id(raw_request_id), version, fingerprint
        )
        run.reservations[ordinal] = fingerprint
        return ordinal

    def save(record: DecisionRecord) -> None:
        run = current.get()
        request = run.request
        if record.request_id != request.request_id:
            raise ValueError("decision_request_mismatch")
        original = run.snapshots.get(1)
        final_version = record.replacement_body_version
        replacement = run.snapshots.get(final_version) if final_version else None
        run.grades[1] = (record.original_grade, record.effective_grade)
        if final_version:
            run.grades[final_version] = (
                record.replacement_original_grade,
                record.replacement_effective_grade,
            )
        bodies = []
        for version, digest in sorted(run.body_hashes.items()):
            snapshot = run.snapshots.get(version)
            original_grade, effective_grade = run.grades.get(version, (None, None))
            bodies.append(
                {
                    "body_version": version,
                    "analysis_id": str(snapshot.result.metadata.analysis_id) if snapshot else None,
                    "original_grade": original_grade,
                    "effective_grade": effective_grade,
                    "text_hash": digest,
                }
            )
        store.record_difc_decision(
            request_id=admin_request_id(request.request_id),
            decision_id=admin_decision_id(request.request_id),
            request_fingerprint=run.fingerprint(),
            destination_id=run.destination_id,
            browser_provider=BROWSER_ORIGINS.get(request.destination),
            record=record.model_dump(mode="json"),
            original_analysis_id=original.result.metadata.analysis_id if original else None,
            replacement_analysis_id=replacement.result.metadata.analysis_id
            if replacement
            else None,
            original_text_hash=text_digest(request.prompt),
            replacement_text_hash=run.body_hashes.get(final_version) if final_version else None,
            analyses=tuple(run.snapshots.values()),
            body_versions=bodies,
            reservation_proofs=run.reservations,
        )

    return create_app(
        resolve_context=get_context,
        analyze=get_analysis,
        record_sink=save,
        reserve_mask_attempt=reserve,
        allow_original_mask=allow_original_mask,
    )
