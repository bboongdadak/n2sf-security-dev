"""Consume an assessment for an in-memory synthetic flow check."""

from enum import StrEnum
from threading import RLock
from weakref import WeakValueDictionary

from pydantic import ValidationError

from security_engine.core.models import CoverageStatus, PendingExposure
from security_engine.core.models.base import BaseSchema
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    EvidenceVerificationError,
    InMemorySyntheticLedger,
)
from security_engine.engines.aggregation.risk.models import (
    ClassificationEvidence,
    ClassificationEvidenceStatus,
    ExtentBinding,
    ExtentKind,
    RecommendationStatus,
    RiskAssessmentResult,
    RiskStatus,
    SecurityGrade,
    TrustDomain,
)


class SyntheticFlowDecision(StrEnum):
    READY_FOR_SYNTHETIC_CHECK = "ready_for_synthetic_check"
    HOLD = "hold"


class SyntheticFlowReason(StrEnum):
    CHECKED = "checked"
    ASSESSMENT_UNAVAILABLE = "assessment_unavailable"
    ASSESSMENT_NOT_CURRENT = "assessment_not_current"
    ASSESSMENT_REPLAYED = "assessment_replayed"
    MANDATORY_GAP = "mandatory_gap"
    RISK_OR_REVIEW = "risk_or_review"
    CLASSIFICATION_UNAVAILABLE = "classification_unavailable"


class SyntheticFlowCheck(BaseSchema):
    decision: SyntheticFlowDecision = SyntheticFlowDecision.HOLD
    reason: SyntheticFlowReason
    risk: RiskStatus = RiskStatus.UNEVALUATED


class SyntheticFlowControl:
    """Inspect original risk results and exact public classifications in one synthetic run."""

    def __init__(self, risk_engine: RiskEngine, ledger: InMemorySyntheticLedger) -> None:
        self._risk_engine = risk_engine
        self._ledger = ledger
        self._consumed: WeakValueDictionary[int, RiskAssessmentResult] = WeakValueDictionary()
        self._lock = RLock()

    def check(
        self,
        assessment: RiskAssessmentResult | None,
        *,
        current: PendingExposure,
        whole: ExtentBinding,
    ) -> SyntheticFlowCheck:
        """Apply the synthetic fixture policy to one exact staged attempt."""
        if assessment is None:
            return SyntheticFlowCheck(reason=SyntheticFlowReason.ASSESSMENT_UNAVAILABLE)
        with self._lock:
            if not self._risk_engine.is_latest(assessment, current=current):
                return SyntheticFlowCheck(reason=SyntheticFlowReason.ASSESSMENT_NOT_CURRENT)
            if id(assessment) in self._consumed:
                return SyntheticFlowCheck(
                    reason=SyntheticFlowReason.ASSESSMENT_REPLAYED, risk=assessment.risk
                )
            self._consumed[id(assessment)] = assessment
            return self._check_current(assessment, current, whole)

    def _check_current(
        self, assessment: RiskAssessmentResult, current: PendingExposure, whole: ExtentBinding
    ) -> SyntheticFlowCheck:
        risk = assessment.risk
        if assessment.coverage is not CoverageStatus.COMPLETE or any(
            gap.required for gap in assessment.gaps
        ):
            return SyntheticFlowCheck(reason=SyntheticFlowReason.MANDATORY_GAP, risk=risk)
        if (
            risk is not RiskStatus.NONE_IN_SCOPE
            or any(
                item.recommendation is not RecommendationStatus.NO_UPLIFT
                for item in (*assessment.findings, *assessment.clauses)
            )
            or any(
                item.status is not RecommendationStatus.NO_UPLIFT
                for item in assessment.recommendations
            )
        ):
            return SyntheticFlowCheck(reason=SyntheticFlowReason.RISK_OR_REVIEW, risk=risk)
        try:
            public = self._is_public(assessment, current, whole)
        except (EvidenceVerificationError, ValidationError):
            public = False
        if not self._risk_engine.is_latest(assessment, current=current):
            return SyntheticFlowCheck(reason=SyntheticFlowReason.ASSESSMENT_NOT_CURRENT)
        if not public:
            return SyntheticFlowCheck(
                reason=SyntheticFlowReason.CLASSIFICATION_UNAVAILABLE, risk=risk
            )
        return SyntheticFlowCheck(
            decision=SyntheticFlowDecision.READY_FOR_SYNTHETIC_CHECK,
            reason=SyntheticFlowReason.CHECKED,
            risk=risk,
        )

    def _is_public(
        self, assessment: RiskAssessmentResult, current: PendingExposure, whole: ExtentBinding
    ) -> bool:
        whole = ExtentBinding.model_validate(whole)
        if (
            whole.extent.kind is not ExtentKind.WHOLE
            or whole.occurrence != assessment.binding.current
        ):
            return False
        snapshot = self._ledger.pin(assessment.binding.business, current)
        policy = snapshot.policy.issuance.reference
        if (
            policy.domain is not TrustDomain.SYNTHETIC
            or policy != assessment.policy
            or snapshot.binding != assessment.binding
        ):
            return False
        check = self._ledger.classify(snapshot, whole)
        return (
            check.status is ClassificationEvidenceStatus.VERIFIED
            and check.grade is SecurityGrade.OPEN
            and any(
                record is not None
                and isinstance(record.value, ClassificationEvidence)
                and record.value.occurrence == whole.occurrence
                for record in map(self._ledger.lookup, check.evidence)
            )
            and self._ledger.is_current(check, snapshot=snapshot)
        )
