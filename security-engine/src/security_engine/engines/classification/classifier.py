import re

from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    SourceSpan,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)

from .models import (
    ClassificationEvidence,
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
    EvidenceKind,
    RawDetector,
    SecurityGrade,
    _highest_grade,
)

_RAW_PATTERNS = {
    RawDetector.PRIVATE_KEY_HEADER: re.compile(
        r"-----BEGIN (?:ENCRYPTED |RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
}


def _protective_evidence(
    analysis: AnalysisResult, policy: ClassificationPolicy
) -> tuple[ClassificationEvidence, ...]:
    subject_types = {entity.entity_id: entity.entity_type for entity in analysis.entities}
    statement_evidence = (
        ClassificationEvidence(
            kind=EvidenceKind.STATEMENT,
            rule_id=rule.rule_id,
            grade=rule.grade,
            source_spans=statement.source_spans,
            statement_id=statement.statement_id,
        )
        for statement in analysis.statements
        if statement.origin is StatementOrigin.EXTRACTED
        and statement.polarity is StatementPolarity.POSITIVE
        and statement.certainty is StatementCertainty.CERTAIN
        and not statement.is_hypothetical
        for rule in policy.statement_rules
        if rule.predicate == statement.predicate
        and (
            rule.subject_type is None
            or rule.subject_type == subject_types[statement.subject.entity_id]
        )
    )
    raw_evidence = (
        ClassificationEvidence(
            kind=EvidenceKind.RAW_PATTERN,
            rule_id=rule.rule_id,
            grade=rule.grade,
            source_spans=(
                SourceSpan(input_id=analysis.input.input_id, start=match.start(), end=match.end()),
            ),
        )
        for rule in policy.raw_rules
        for match in _RAW_PATTERNS[rule.detector].finditer(analysis.input.text)
    )
    return (*statement_evidence, *raw_evidence)


def classify(analysis: AnalysisResult, policy: ClassificationPolicy) -> ClassificationResult:
    complete = analysis.status is AnalysisStatus.SUCCESS
    grade = None
    evidence: tuple[ClassificationEvidence, ...] = ()

    if analysis.input.context.organization_id != policy.organization_id:
        reason = ClassificationReason.POLICY_SCOPE_MISMATCH
    elif evidence := _protective_evidence(analysis, policy):
        grade = _highest_grade(evidence)
        reason = ClassificationReason.PROTECTIVE_RULE_MATCH
    else:
        approval = None
        if complete:
            approval = next(
                (rule for rule in policy.public_approvals if rule.text == analysis.input.text),
                None,
            )
        if approval is None:
            reason = ClassificationReason.NO_MATCH
        else:
            grade = SecurityGrade.O
            reason = ClassificationReason.EXPLICIT_PUBLIC_APPROVAL
            evidence = (
                ClassificationEvidence(
                    kind=EvidenceKind.PUBLIC_APPROVAL,
                    rule_id=approval.rule_id,
                    grade=grade,
                    source_spans=(
                        SourceSpan(
                            input_id=analysis.input.input_id,
                            start=0,
                            end=len(analysis.input.text),
                        ),
                    ),
                ),
            )

    reasons = (reason,) if complete else (reason, ClassificationReason.ANALYSIS_INCOMPLETE)
    return ClassificationResult(
        input_id=analysis.input.input_id,
        analysis_id=analysis.metadata.analysis_id,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        analysis_status=analysis.status,
        recommended_grade=grade,
        review_required=not complete or grade is None,
        reason_codes=reasons,
        evidence=evidence,
    )
