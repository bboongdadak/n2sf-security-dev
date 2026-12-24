import re
from collections.abc import Iterator
from uuid import UUID

from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    Entity,
    EntityMention,
    InputDirection,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)

from .general import matches_general_query
from .models import (
    ClassificationEvidence,
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
    ClassificationStatus,
    EvidenceKind,
    GeneralQueryEvidence,
    RawDetector,
    RawPatternRule,
    SecurityGrade,
    StatementRule,
    _highest_grade,
)
from .university import UNIVERSITY_RAW_PATTERNS

_RAW_PATTERNS = {
    RawDetector.BEARER_AUTHORIZATION_HEADER: re.compile(
        r"^[ \t]*Authorization:[ \t]*Bearer[ \t]+(?P<token>[A-Za-z0-9._~+/-]{20,}=*)"
        r"(?=[ \t]*\r?$)",
        re.ASCII | re.IGNORECASE | re.MULTILINE,
    ),
    RawDetector.PRIVATE_KEY_HEADER: re.compile(
        r"-----BEGIN (?:ENCRYPTED |RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
}
_IPV4_LITERAL = re.compile(
    r"(?<![A-Za-z0-9_.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_]|\.[A-Za-z0-9_.])"
)
_KRW_AMOUNT = r"(?:[1-9][0-9]{0,2}(?:,[0-9]{3})+|[0-9]+)[ \t]*(?:만[ \t]*)?원"


def _raw_matches(rule: RawPatternRule, text: str) -> Iterator[re.Match[str]]:
    if rule.detector is RawDetector.REGISTERED_IPV4:
        addresses = set(rule.registered_ipv4)
        return (match for match in _IPV4_LITERAL.finditer(text) if match.group() in addresses)
    if rule.detector is RawDetector.REGISTERED_EMPLOYEE_SALARY:
        employee_names = "|".join(map(re.escape, rule.registered_employee_names))
        # Match only an explicit standalone payroll statement with no qualifying prose.
        return re.finditer(
            rf"^[ \t]*(?P<clause>직원[ \t]+(?:{employee_names})의[ \t]+"
            rf"(?:이번[ \t]+달[ \t]+)?(?:월급|(?:월[ \t]*)?급여|기본급)"
            rf"(?:은|는)[ \t]+{_KRW_AMOUNT}[ \t]*(?:이다|입니다)\.?)(?=[ \t]*\r?$)",
            text,
            re.MULTILINE,
        )
    if rule.detector.value in UNIVERSITY_RAW_PATTERNS:
        return UNIVERSITY_RAW_PATTERNS[rule.detector.value].finditer(text)
    return _RAW_PATTERNS[rule.detector].finditer(text)


def _matches_subject(
    rule: StatementRule,
    statement: Statement,
    subject: Entity,
    mentions: dict[UUID, EntityMention],
    text: str,
) -> bool:
    if rule.subject_type is not None and rule.subject_type != subject.entity_type:
        return False
    if not rule.subject_names:
        return True
    return any(
        mention.entity_type == subject.entity_type
        and text[source.start : source.end] in rule.subject_names
        and any(
            span.start <= source.start < source.end <= span.end for span in statement.source_spans
        )
        for mention_id in subject.mention_ids
        for mention in (mentions[mention_id],)
        for source in (mention.source_span,)
    )


def _protective_evidence(
    analysis: AnalysisResult, policy: ClassificationPolicy, subjects=None
) -> tuple[ClassificationEvidence, ...]:
    entities = {entity.entity_id: entity for entity in analysis.entities}
    mentions = {mention.mention_id: mention for mention in analysis.mentions}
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
        and _matches_subject(
            rule, statement, entities[statement.subject.entity_id], mentions, analysis.input.text
        )
    )
    raw_evidence = (
        ClassificationEvidence(
            kind=EvidenceKind.RAW_PATTERN,
            rule_id=rule.rule_id,
            grade=rule.grade,
            source_spans=(
                SourceSpan(
                    input_id=analysis.input.input_id,
                    start=match.start(match.lastgroup or 0),
                    end=match.end(match.lastgroup or 0),
                ),
            ),
        )
        for rule in policy.raw_rules
        for match in _raw_matches(rule, analysis.input.text)
        if subjects is None or not subjects.rejects_person_interpretation(rule, match)
    )
    return (*statement_evidence, *raw_evidence)


def classify(analysis: AnalysisResult, policy: ClassificationPolicy) -> ClassificationResult:
    return _classify(analysis, policy)


def _classify(analysis: AnalysisResult, policy: ClassificationPolicy, *, subjects=None):
    complete = analysis.status is AnalysisStatus.SUCCESS
    grade = None
    general_evidence = None
    evidence: tuple[ClassificationEvidence, ...] = ()

    if analysis.input.context.organization_id != policy.organization_id:
        reason = ClassificationReason.POLICY_SCOPE_MISMATCH
    elif evidence := _protective_evidence(analysis, policy, subjects):
        grade = _highest_grade(evidence)
        reason = ClassificationReason.PROTECTIVE_RULE_MATCH
    else:
        approval = None
        if complete:
            approval = next(
                (rule for rule in policy.public_approvals if rule.text == analysis.input.text),
                None,
            )
        if approval is None and complete and policy.synthetic_public_types:
            from .synthetic_types import checked_input
            claim = checked_input(analysis)
            if claim is not None:
                approval = next((rule for rule in policy.synthetic_public_types
                                 if rule.category == claim.category), None)
        if approval is None:
            reason = ClassificationReason.NO_MATCH
            # Absence of a protective match is not proof. Require completed
            # analysis, no factual artifacts, INPUT scope, and a full match
            # to an explicitly enabled non-referential query grammar.
            if (
                complete and analysis.input.context.direction is InputDirection.INPUT
                and not (analysis.mentions or analysis.entities or analysis.statements)
            ):
                rules = [rule for rule in policy.general_query_rules
                         if matches_general_query(analysis.input.text, rule.category)]
                if len(rules) == 1:
                    rule = rules[0]
                    reason = ClassificationReason.GENERAL_QUERY_CONFIRMED
                    general_evidence = GeneralQueryEvidence(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        source_span=SourceSpan(
                            input_id=analysis.input.input_id,
                            start=0, end=len(analysis.input.text),
                        ),
                    )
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
        classification_status=(
            ClassificationStatus.GENERAL if general_evidence is not None
            else ClassificationStatus.CLASSIFIED if grade is not None
            else ClassificationStatus.UNRESOLVED
        ),
        review_required=not complete or (grade is None and general_evidence is None),
        reason_codes=reasons,
        evidence=evidence,
        general_evidence=general_evidence,
    )
