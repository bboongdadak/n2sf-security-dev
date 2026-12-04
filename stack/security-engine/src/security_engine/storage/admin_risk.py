"""Check risk evidence against the current analysis without inferring historical exposure."""

from collections.abc import Iterator
from hmac import compare_digest

from security_engine.core.models import AnalysisResult, InputData, StatementOrigin
from security_engine.engines.aggregation.risk.ledger import selected_content_digest
from security_engine.engines.aggregation.risk.models import (
    ExtentBinding,
    ExtentKind,
    InformationExtent,
    OccurrenceKind,
    ProofAssessmentEvidence,
    RiskAssessmentResult,
    text_digest,
)


def extent_matches_payload(
    extent: InformationExtent, source: InputData, analysis: AnalysisResult | None
) -> bool:
    """Verify the asset and its selected evidence against the exact stored content."""
    if not compare_digest(text_digest(source.text), extent.asset.content_digest):
        return False
    if extent.kind is ExtentKind.WHOLE:
        return True
    if any(
        span.input_id != source.input_id or span.end > len(source.text) for span in extent.spans
    ):
        return False
    if extent.kind is ExtentKind.CLAIM and (
        analysis is None
        or not any(
            statement.statement_id == extent.statement_id
            and statement.origin is StatementOrigin.EXTRACTED
            and statement.source_spans == extent.spans
            for statement in analysis.statements
        )
    ):
        return False
    return compare_digest(extent.content_digest, selected_content_digest(source, extent.spans))


def _extent_bindings(
    result: RiskAssessmentResult, proofs: list[ProofAssessmentEvidence]
) -> Iterator[ExtentBinding]:
    for classification in result.classifications:
        yield classification.binding
    for finding in result.findings:
        if finding.higher_grade_extent:
            yield finding.higher_grade_extent
        if finding.target.linked_extent:
            yield finding.target.linked_extent
    for recommendation in result.recommendations:
        if recommendation.target.linked_extent:
            yield recommendation.target.linked_extent
    for gap in result.gaps:
        if gap.target and gap.target.linked_extent:
            yield gap.target.linked_extent
    for proof in proofs:
        yield from proof.participants


def matches_risk_evidence(result: RiskAssessmentResult, analysis: AnalysisResult) -> bool:
    current = result.binding.current
    proofs = [finding.proof_evidence for finding in result.findings if finding.proof_evidence]
    proofs.extend(result.rejected_proofs)
    for binding in set(_extent_bindings(result, proofs)):
        occurrence = binding.occurrence
        if occurrence.scope != current.scope:
            return False
        if occurrence.kind is OccurrenceKind.CURRENT and (
            occurrence != current
            or not extent_matches_payload(binding.extent, analysis.input, analysis)
        ):
            return False
    ids = {statement.statement_id for statement in analysis.statements}
    for proof in proofs:
        for occurrence, statement_id in (*proof.sources, *proof.counterevidence):
            if occurrence.scope != current.scope:
                return False
            if occurrence.kind is OccurrenceKind.CURRENT and (
                occurrence != current or statement_id not in ids
            ):
                return False
    return True
