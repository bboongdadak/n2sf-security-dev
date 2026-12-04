"""Shared information analysis, with sequential local-model extraction and verification."""

from collections import defaultdict
from dataclasses import dataclass, field
from time import perf_counter
from uuid import uuid4

from pydantic import ValidationError

from security_engine.core.llm import (
    LLMClient,
    LLMError,
    LLMGenerationInterruptedError,
    LLMResponseError,
    LLMTimeoutError,
)
from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    EntityReference,
    InputData,
    LiteralDatatype,
    LiteralValue,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)

from .claims import (
    DEMONSTRATIVES,
    NAME_HEADS,
    REFERENCE_NAME,
    VerifiedClaim,
    plausible_claim_contexts,
    verify_claim,
)
from .clauses import recoverable_claims
from .normalization import normalize_literal, normalize_value, rule_candidates
from .raw import RawAttribute, RawClaim, RawExtraction, RawExtractionEnvelope, RawRelation
from .resolution import resolve
from .source import (
    CONTEXT_TOKENS,
    GENERATION_TOKENS,
    MAX_CALLS,
    Document,
    Window,
    is_word,
    make_request,
    split_document,
    trusted_offsets,
    whole_term,
)
from .trace import (
    AnalysisTrace,
    ChunkTrace,
    Finding,
    MentionTrace,
    NormalizationTrace,
    Rejection,
    StageTrace,
)
from .vocabulary import RELATIONS, VALUE_TYPES, EntityType, Predicate, normalize_predicate, normalize_type

INVALID = AnalysisIssueCode.INVALID_DATA
INCOMPLETE = AnalysisIssueCode.INCOMPLETE
PROCESSING = AnalysisIssueCode.PROCESSING_ERROR
INVALID_EVIDENCE = {
    "wrong_offset",
    "missing_text",
    "ambiguous_text",
    "cross_context_quote",
    "quote_missing_component",
}
ARGUMENT_ERRORS = {
    "missing_reference",
    "reference_at_wrong_position",
    "unresolved_reference",
    "unresolved_coreference",
}
LIMIT_ERRORS = {"hard_boundary", "call_limit", "observed_input_budget_overrun"}


def _category(stage: str, reason: str) -> str | None:
    if reason in INVALID_EVIDENCE or reason == "unsupported_mention_boundary":
        return "evidence_mismatch"
    if reason in ARGUMENT_ERRORS:
        return "argument_mismatch"
    if reason in LIMIT_ERRORS:
        return "processing_limit"
    if reason == "llm_timeout":
        return "timeout"
    if stage == "llm":
        return "analysis_failure"
    return None


@dataclass
class Diagnostics:
    issues: dict[AnalysisIssueCode, None] = field(default_factory=dict)
    rejections: dict[Rejection, None] = field(default_factory=dict)
    findings: dict[Finding, None] = field(default_factory=dict)

    def record(
        self,
        stage: str,
        reason: str,
        issue: AnalysisIssueCode,
        window: Window | None = None,
        span: SourceSpan | None = None,
        category: str | None = None,
    ) -> None:
        self.issues[issue] = None
        rejection = Rejection(
            stage,
            reason,
            window.start if window else None,
            span,
            category or _category(stage, reason),
        )
        self.rejections[rejection] = None


@dataclass(frozen=True)
class ProposedMention:
    kind: EntityType
    spans: tuple[SourceSpan, ...]


def _propose_mentions(
    document: Document,
    window: Window,
    output: RawExtraction,
    diagnostics: Diagnostics,
) -> dict[str, set[ProposedMention]]:
    proposals = defaultdict(set)
    for item in output.entities:
        kind = normalize_type(item.type)
        if kind is None or (kind in VALUE_TYPES and normalize_value(kind, item.name) is None):
            diagnostics.record("entities", "unsupported_entity_type_or_value", INCOMPLETE, window)
            continue
        offsets, error = trusted_offsets(document.text, item.name, item.start, window)
        if error:
            diagnostics.record("evidence", error, INVALID, window)
            continue
        spans = []
        for offset in offsets:
            end = offset + len(item.name)
            if whole_term(document.text, offset, end) and not document.blocked(offset, end):
                spans.append(document.span(offset, end))
        if not spans:
            diagnostics.record("evidence", "unsupported_mention_boundary", INCOMPLETE, window)
            continue
        proposals[item.name].add(ProposedMention(kind, tuple(spans)))
    return proposals


def _window_candidates(
    document: Document,
    window: Window,
    output: RawExtraction,
    diagnostics: Diagnostics,
) -> tuple[dict[SourceSpan, set[EntityType]], dict[SourceSpan, EntityType], set[VerifiedClaim]]:
    proposals = _propose_mentions(document, window, output, diagnostics)
    offered = defaultdict(set)
    for variants in proposals.values():
        for variant in variants:
            for span in variant.spans:
                offered[span].add(variant.kind)
    scope = recoverable_claims(document, window, offered)
    scoped = scope.claims
    for span in sorted(scope.unresolved, key=lambda item: item.start):
        diagnostics.record("resolution", "unresolved_coreference", INCOMPLETE, window, span)
    for span in sorted(scope.unverified, key=lambda item: item.start):
        diagnostics.record("semantics", "claim_not_verified", INCOMPLETE, window, span)
    verified = set()
    anchored = {(_surface(document, span), span) for span in scope.anchors}
    raw_claims = (*output.attributes, *output.relations)
    for claim in raw_claims:
        # Models sometimes put a literal attribute in the relation array.
        # Repair only when the existing source rules independently establish
        # the exact subject, predicate, literal and quotation.
        if isinstance(claim, RawRelation):
            corrected = _recover_source_proven_attribute(document, window, claim, scoped, proposals)
            reason = "source_proven_attribute_recovered"
            if corrected is None:
                corrected = _recover_literal_relation(document, window, claim, scoped, proposals)
                reason = ("self_reference_schedule_recovered" if claim.subject == claim.object
                          else "literal_relation_recovered")
            if corrected is not None:
                claim, proof = corrected
                diagnostics.findings[
                    Finding(reason, proof.evidence, "recovered", "attribute")
                ] = None
        relation = isinstance(claim, RawRelation)
        if claim.subject not in proposals or (relation and claim.object not in proposals):
            diagnostics.record("evidence", "missing_reference", INVALID, window)
            continue
        candidate, reason, span = _verify_candidate(document, window, claim, scoped)
        if (candidate is None and reason == "unsupported_semantics" and relation
                and claim.subject != claim.object):
            # Recover direction only from an independently established source claim.
            # Do not infer a relation by swapping on the basis of entity types alone.
            swapped = claim.model_copy(update={"subject": claim.object, "object": claim.subject})
            proof, _, _ = _verify_candidate(document, window, swapped, scoped)
            if (proof is not None and proof in scoped and proof.value is None
                    and (claim.polarity, claim.certainty, claim.is_hypothetical)
                    == (proof.polarity, proof.certainty, proof.is_hypothetical)
                    and all(any(ref in p.spans and p.kind not in VALUE_TYPES
                                for p in proposals[name])
                            for name, ref in ((swapped.subject, proof.subject),
                                              (swapped.object, proof.target)))):
                claim, candidate = swapped, proof
                diagnostics.findings[Finding("relation_direction_recovered", proof.evidence,
                                             "recovered", "relation")] = None
        if candidate is None:
            issue = INVALID if reason in INVALID_EVIDENCE else INCOMPLETE
            diagnostics.record(
                "evidence" if issue is INVALID else "semantics",
                reason,
                issue,
                window,
                span,
                _claim_category(document, window, claim, reason, scoped),
            )
            continue
        needed = [
            (claim.subject, _raw_referent(document, claim.subject, candidate.subject, candidate))
        ]
        if relation:
            needed.append(
                (claim.object, _raw_referent(document, claim.object, candidate.target, candidate))
            )
        if not all(
            any(
                span in proposal.spans and proposal.kind not in VALUE_TYPES
                for proposal in proposals[name]
            )
            for name, span in needed
        ):
            diagnostics.record(
                "evidence", "reference_at_wrong_position", INVALID, window, candidate.evidence
            )
            continue
        anchored.update(needed)
        verified.add(candidate)
        if (claim.polarity, claim.certainty, claim.is_hypothetical) != (
            candidate.polarity,
            candidate.certainty,
            candidate.is_hypothetical,
        ):
            diagnostics.findings[
                Finding(
                    "claim_state_mismatch",
                    candidate.evidence,
                    "recovered",
                    "relation" if relation else "attribute",
                )
            ] = None

    for candidate in scoped - verified:
        verified.add(candidate)
        anchored.add((_surface(document, candidate.subject), candidate.subject))
        relation = candidate.value is None
        if relation:
            anchored.add((_surface(document, candidate.target), candidate.target))
        matching_raw = any(
            _raw_candidate_for_scope(document, window, raw, candidate) for raw in raw_claims
        )
        reason = "rule_candidate_recovered" if matching_raw else "llm_candidate_missing"
        diagnostics.findings[
            Finding(
                reason, candidate.evidence, "recovered", "relation" if relation else "attribute"
            )
        ] = None

    mentions = defaultdict(set)
    resolved_references = {candidate.reference for candidate in scoped}
    for name, variants in proposals.items():
        for proposal in variants:
            candidate_spans = []
            for span in proposal.spans:
                reference_span = _reference_span(document, span)
                if reference_span is None:
                    candidate_spans.append(span)
                elif reference_span not in resolved_references:
                    diagnostics.record(
                        "resolution", "unresolved_coreference", INCOMPLETE, window, reference_span
                    )
            if not candidate_spans:
                continue
            if len(proposal.spans) > 1:
                candidate_spans = [span for span in candidate_spans if (name, span) in anchored]
            if not candidate_spans:
                diagnostics.record("evidence", "ambiguous_text", INVALID, window)
            for span in candidate_spans:
                if not _shadowed_mention(document, span, scope.anchors):
                    mentions[span].add(proposal.kind)
    return mentions, scope.mentions, verified


def _surface(document: Document, span: SourceSpan) -> str:
    return document.text[span.start : span.end]


def _reference_span(document: Document, span: SourceSpan) -> SourceSpan | None:
    name = _surface(document, span)
    if REFERENCE_NAME.fullmatch(name):
        return span
    if name not in NAME_HEADS:
        return None
    # A model may omit the determiner when it lists an entity. Check its exact
    # original position before treating the head as an independent mention.
    cursor = span.start
    while cursor and document.text[cursor - 1] in " \t":
        cursor -= 1
    if cursor == span.start:
        return None
    for determiner in DEMONSTRATIVES:
        start = cursor - len(determiner)
        if (
            start >= 0
            and (start == 0 or not is_word(document.text[start - 1]))
            and document.text[start:cursor] == determiner
        ):
            return document.span(start, span.end)
    return None


def _shadowed_mention(document: Document, span: SourceSpan, anchors: set[SourceSpan]) -> bool:
    if span in anchors:
        return False
    for child in anchors:
        if child.end != span.end or not span.start < child.start:
            continue
        if any(
            span.start == owner.start < owner.end < child.start
            and document.text[owner.end : child.start].rstrip() == "의"
            for owner in anchors
        ):
            return True
    return False


def _raw_referent(
    document: Document, name: str, span: SourceSpan, claim: VerifiedClaim
) -> SourceSpan:
    if (
        claim.reference
        and span == claim.shared_argument
        and _surface(document, claim.reference) == name
    ):
        return claim.reference
    return span


def _same_claim(
    document: Document, raw: RawClaim, claim: VerifiedClaim, *, exact_value: bool = True
) -> bool:
    subject = _raw_referent(document, raw.subject, claim.subject, claim)
    if raw.subject != _surface(document, subject):
        return False
    if normalize_predicate(raw.predicate) is not claim.predicate:
        return False
    if isinstance(raw, RawRelation):
        target = _raw_referent(document, raw.object, claim.target, claim)
        return claim.value is None and raw.object == _surface(document, target)
    if claim.value is None:
        return False
    if exact_value:
        return raw.value == _surface(document, claim.target)
    return normalize_literal(claim.predicate, raw.value) == claim.value


def _raw_candidate_for_scope(
    document: Document, window: Window, raw: RawClaim, claim: VerifiedClaim
) -> bool:
    if not _same_claim(document, raw, claim, exact_value=False):
        return False
    offsets, _ = trusted_offsets(document.text, raw.evidence, raw.start, window)
    # An invalid quotation cannot show where an offered candidate belongs.
    if not offsets:
        return True
    context = document.context(claim.evidence.start)
    return any(
        document.context(offset) == context
        and offset < claim.evidence.end
        and offset + len(raw.evidence) > claim.evidence.start
        for offset in offsets
    )


def _verify_candidate(
    document: Document, window: Window, raw: RawClaim, scoped: set[VerifiedClaim]
) -> tuple[VerifiedClaim | None, str | None, SourceSpan | None]:
    matching = [claim for claim in scoped if _same_claim(document, raw, claim, exact_value=False)]
    if not matching:
        return verify_claim(document, window, raw)
    offsets, error = trusted_offsets(document.text, raw.evidence, raw.start, window)
    if error:
        return None, error, None
    if len(offsets) != 1:
        return None, "ambiguous_text", None
    quote = document.span(offsets[0], offsets[0] + len(raw.evidence))
    context = document.context(quote.start)
    if quote.end > context.end:
        return None, "cross_context_quote", quote
    matching = [
        candidate
        for candidate in matching
        if context.start <= candidate.evidence.start < candidate.evidence.end <= context.end
    ]
    if not matching:
        return verify_claim(document, window, raw)
    supported = []
    for candidate in matching:
        cited = tuple(
            candidate.reference
            if span == candidate.shared_argument and candidate.reference
            else span
            for span in (candidate.subject, candidate.target, candidate.anchor)
        )
        if all(
            span == candidate.shared_argument or quote.start <= span.start < span.end <= quote.end
            for span in cited
        ):
            supported.append(candidate)
    if len(supported) == 1:
        return supported[0], None, None
    if len(supported) > 1:
        return None, "ambiguous_text", quote
    return None, "quote_missing_component", quote


def _recover_source_proven_attribute(
    document: Document,
    window: Window,
    raw: RawRelation,
    scoped: set[VerifiedClaim],
    proposals: dict[str, set[ProposedMention]],
) -> tuple[RawAttribute, VerifiedClaim] | None:
    """Re-ground malformed relations against an independently verified attribute.

    A literal label, repeated owner or equivalent literal is not a new
    relation. A partial quote may be extended only within its unique, fully
    parsed source context and only if it contains the complete attribute
    label, value and ending. Explicit literal arguments require the whole
    context and exact normalized value. No fabricated quotation, conflicting
    value or other entity may be repaired.
    """
    raw_predicate = normalize_predicate(raw.predicate)
    if raw_predicate is None:
        return None
    offsets, error = trusted_offsets(document.text, raw.evidence, raw.start, window)
    if error or len(offsets) != 1:
        return None
    quote = document.span(offsets[0], offsets[0] + len(raw.evidence))
    context = document.context(quote.start)
    if quote.end != context.end or document.blocked(context.start, context.end):
        return None
    candidates = [p for p in scoped if p.evidence.start < context.end
                  and p.evidence.end > context.start]
    if len(candidates) != 1:
        return None
    proof = candidates[0]
    if (proof.evidence != context or proof.value is None or proof.predicate in RELATIONS
            or proof.anchor is None or proof.reference is not None
            or proof.shared_argument is not None
            or proof.subject == proof.target
            or not (context.start <= proof.subject.start < proof.subject.end <= context.end)
            or not (quote.start <= proof.target.start < proof.target.end <= quote.end)
            or not (quote.start <= proof.anchor.start < proof.anchor.end <= quote.end)
            or (raw.polarity, raw.certainty, raw.is_hypothetical)
            != (proof.polarity, proof.certainty, proof.is_hypothetical)):
        return None
    # If the model omitted the subject in its quotation, only the exact
    # attribute-label suffix of the verified context can be extended.
    if quote != context and not (proof.subject.end <= quote.start == proof.anchor.start):
        return None
    owner = _surface(document, proof.subject)
    label = _surface(document, proof.anchor)
    # Resolve argument roles from the source proof, not the array or order.
    # Reversed arguments and explicit literals require a full quotation.
    if raw.subject == owner:
        other = raw.object
    elif raw.object == owner and quote == context:
        other = raw.subject
    else:
        return None
    roles = {p.kind for p in proposals.get(owner, ()) if proof.subject in p.spans}
    if len(roles) != 1 or roles & VALUE_TYPES:
        return None
    if _verify_candidate(document, window, raw, scoped)[0] is not None:
        return None
    if other != owner:
        if any(p.kind not in VALUE_TYPES for p in proposals.get(other, ())):
            return None
        literal_matches = (quote == context
                           and normalize_literal(proof.predicate, other) == proof.value)
        label_matches = other == label or label.startswith(other + " ")
        if not (literal_matches or label_matches):
            return None
    else:
        literal_matches = False
    # Preserve the existing attribute-array repair contract. A different
    # attribute predicate is conflicting evidence, not a relation-role error.
    if raw_predicate not in RELATIONS:
        if raw_predicate != proof.predicate or not literal_matches:
            return None
    value = _surface(document, proof.target)
    if normalize_literal(proof.predicate, value) != proof.value:
        return None
    converted = RawAttribute.model_validate({**raw.model_dump(exclude={"object"}),
                                           "subject": owner,
                                           "predicate": proof.predicate.value, "value": value,
                                           "evidence": _surface(document, context),
                                           "start": context.start - window.start})
    checked, _, _ = _verify_candidate(document, window, converted, scoped)
    return (converted, proof) if checked == proof else None


def _recover_literal_relation(
    document: Document,
    window: Window,
    raw: RawRelation,
    scoped: set[VerifiedClaim],
    proposals: dict[str, set[ProposedMention]],
) -> tuple[RawAttribute, VerifiedClaim] | None:
    predicate = normalize_predicate(raw.predicate)
    if predicate is None or predicate in RELATIONS or raw.subject not in proposals:
        return None
    value = raw.object
    if raw.object == raw.subject:
        # A small model may repeat the subject as the object of a date
        # attribute. Never treat a genuine entity relation this way. Recover
        # only a uniquely proven explicit schedule in an entire quoted clause.
        if predicate is not Predicate.SCHEDULED_FOR:
            return None
        offsets, error = trusted_offsets(document.text, raw.evidence, raw.start, window)
        if error or len(offsets) != 1:
            return None
        quote = document.span(offsets[0], offsets[0] + len(raw.evidence))
        if quote != document.context(quote.start) or document.blocked(quote.start, quote.end):
            return None
        candidates = [
            item for item in scoped
            if item.predicate is predicate and item.value is not None
            and item.evidence == quote
            and item.reference is None and item.shared_argument is None
            and _surface(document, item.subject) == raw.subject
            and any(p.kind is EntityType.INFORMATION_SYSTEM and item.subject in p.spans
                    for p in proposals[raw.subject])
            and quote.start <= item.target.start < item.target.end <= quote.end
        ]
        if len(candidates) != 1:
            return None
        value = _surface(document, candidates[0].target)
    elif any(item.kind not in VALUE_TYPES for item in proposals.get(raw.object, ())):
        return None
    converted = RawAttribute.model_validate(
        {**raw.model_dump(exclude={"object"}), "value": value}
    )
    proof, _, _ = _verify_candidate(document, window, converted, scoped)
    if proof is None or proof not in scoped or proof.value is None:
        return None
    if normalize_literal(predicate, value) != proof.value:
        return None
    subject = _raw_referent(document, raw.subject, proof.subject, proof)
    if not any(
        subject in item.spans and item.kind not in VALUE_TYPES
        for item in proposals[raw.subject]
    ):
        return None
    if (raw.polarity, raw.certainty, raw.is_hypothetical) != (
        proof.polarity, proof.certainty, proof.is_hypothetical
    ):
        return None
    return converted, proof


def _claim_category(
    document: Document,
    window: Window,
    raw: RawClaim,
    reason: str,
    scoped: set[VerifiedClaim],
) -> str | None:
    if reason == "unsupported_predicate":
        return "unsupported_relation" if isinstance(raw, RawRelation) else "unsupported_attribute"
    if reason == "unsupported_semantics" and isinstance(raw, RawRelation):
        swapped = raw.model_copy(update={"subject": raw.object, "object": raw.subject})
        candidate, _, _ = _verify_candidate(document, window, swapped, scoped)
        if candidate is not None:
            return "direction_mismatch"
    return None


def _choose_types(
    llm: dict[SourceSpan, set[EntityType]],
    rule: dict[SourceSpan, EntityType],
    diagnostics: Diagnostics,
) -> dict[SourceSpan, EntityType]:
    confirmed = rule.copy()
    for span, candidates in llm.items():
        if span in rule:
            if candidates - {rule[span]}:
                diagnostics.record("entities", "type_conflict", INVALID, span=span)
        elif len(candidates) == 1:
            confirmed[span] = next(iter(candidates))
        else:
            diagnostics.record("entities", "type_conflict", INVALID, span=span)
    return confirmed


def _eligible_claims(
    claims: set[VerifiedClaim],
    types: dict[SourceSpan, EntityType],
    diagnostics: Diagnostics,
) -> tuple[VerifiedClaim, ...]:
    accepted = []
    for claim in sorted(
        claims,
        key=lambda item: (
            item.evidence.start,
            item.subject.start,
            item.target.start,
            item.predicate,
        ),
    ):
        needs_object = claim.value is None
        if (
            claim.subject not in types
            or types[claim.subject] in VALUE_TYPES
            or (needs_object and (claim.target not in types or types[claim.target] in VALUE_TYPES))
        ):
            diagnostics.record("entities", "unresolved_reference", INCOMPLETE, span=claim.evidence)
        else:
            accepted.append(claim)
    return tuple(accepted)


def _identifiers(claims: tuple[VerifiedClaim, ...]) -> dict[SourceSpan, set[str]]:
    found = defaultdict(set)
    for claim in claims:
        if (
            claim.predicate is Predicate.IDENTIFIER
            and claim.polarity is StatementPolarity.POSITIVE
            and claim.certainty is StatementCertainty.CERTAIN
            and not claim.is_hypothetical
        ):
            found[claim.subject].add(str(claim.value))
    return found


def _statement(claim: VerifiedClaim, entity_ids: dict) -> Statement:
    if claim.value is None:
        target = EntityReference(entity_id=entity_ids[claim.target])
    else:
        datatype = (
            LiteralDatatype.INTEGER if isinstance(claim.value, int) else LiteralDatatype.STRING
        )
        target = LiteralValue(datatype=datatype, value=claim.value)
    return Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entity_ids[claim.subject]),
        predicate=claim.predicate.value,
        object=target,
        polarity=claim.polarity,
        certainty=claim.certainty,
        is_hypothetical=claim.is_hypothetical,
        origin=StatementOrigin.EXTRACTED,
        source_spans=claim.source_spans,
    )


def _llm_error(error: BaseException) -> tuple[str, AnalysisIssueCode]:
    if isinstance(error, LLMTimeoutError):
        return "llm_timeout", PROCESSING
    if isinstance(error, LLMGenerationInterruptedError):
        return "llm_generation_incomplete", INCOMPLETE
    if isinstance(error, LLMResponseError):
        return "llm_invalid_" + error.stage, INVALID
    if isinstance(error, ValidationError):
        return "llm_invalid_schema", INVALID
    return "llm_processing_error", PROCESSING


def _stages(diagnostics: Diagnostics, called: bool, attempted: bool) -> tuple[StageTrace, ...]:
    stages = (
        "rules",
        "chunking",
        "llm",
        "evidence",
        "semantics",
        "entities",
        "normalization",
        "resolution",
    )
    incomplete = {item.stage for item in diagnostics.rejections}
    return tuple(
        StageTrace(stage, "incomplete" if stage in incomplete else "completed")
        if (stage != "llm" or called) and (stage != "chunking" or attempted)
        else StageTrace(stage, "skipped")
        for stage in stages
    )


def _independent_retry_windows(document: Document, window: Window, diagnostics: Diagnostics) -> tuple[Window, ...]:
    """Retry at most three complete sentence contexts after a candidate-level failure."""
    repairable = {"missing_text", "missing_reference", "quote_missing_component",
                  "unsupported_semantics", "unsupported_predicate"}
    if (window.hard_boundary or not diagnostics.rejections
            or any(r.reason not in repairable for r in diagnostics.rejections)
            or (window.start != 0 and window.start not in document.ends)
            or window.end not in document.ends):
        return ()
    parts = []
    start = window.start
    for end in document.ends:
        if end <= start:
            continue
        if end > window.end:
            break
        left, right = start, end
        while left < right and document.text[left].isspace():
            left += 1
        while right > left and document.text[right-1].isspace():
            right -= 1
        if left < right:
            parts.append(Window(left, right))
        start = end
    return tuple(parts) if 2 <= len(parts) <= 3 else ()


def _retry_preserves_proofs(document, window, rules, old_mentions, old_lexical, old_claims,
                            mentions, lexical, claims, diagnostics):
    """Only accept a clean independent extraction with complete source coverage.

    Never discard an earlier verified claim or type, even if the retry omits it.
    The policy and final full-document verification still run afterwards.
    """
    if diagnostics.issues or not claims or not old_claims.issubset(claims):
        return False
    rule_types = {r.source_span: r.kind for r in rules
                  if window.start <= r.source_span.start < r.source_span.end <= window.end}
    old_types = _choose_types(old_mentions, {**old_lexical, **rule_types}, Diagnostics())
    types = _choose_types(mentions, {**lexical, **rule_types}, diagnostics)
    if diagnostics.issues or any(types.get(s) != kind for s, kind in old_types.items()):
        return False
    # Do not replace contradictory old mention types by a retry's chosen type.
    if any(kinds - {types.get(span)} for span, kinds in old_mentions.items()):
        return False
    eligible = _eligible_claims(claims, types, diagnostics)
    if diagnostics.issues or len(eligible) != len(claims):
        return False
    covered = {i for claim in eligible for span in claim.source_spans
               for i in range(span.start, span.end)}
    return all(i in covered or document.text[i].isspace()
               for i in range(window.start, window.end))


class InformationAnalyzer:
    """Analyze one immutable input snapshot using a caller-owned local LLM client."""

    def __init__(self, client: LLMClient, *, max_llm_calls: int = MAX_CALLS) -> None:
        if not isinstance(max_llm_calls, int) or not 1 <= max_llm_calls <= MAX_CALLS:
            raise ValueError("invalid analysis call limit")
        self._client = client
        self._max_llm_calls = max_llm_calls

    async def _extract_window(self, document: Document, window: Window, diagnostics: Diagnostics,
                              chunks: list[ChunkTrace], capture_raw: bool):
        span = document.span(window.start, window.end)
        if window.hard_boundary:
            diagnostics.record("chunking", "hard_boundary", INCOMPLETE, window, span)
        call_start = perf_counter()
        metadata = None
        error_code = None
        invalid_candidates = ()
        try:
            response = await self._client.generate(
                make_request(document.text[window.start : window.end]),
                RawExtractionEnvelope,
            )
            metadata = response.metadata
            envelope = RawExtractionEnvelope.model_validate(response.output)
            output, invalid_candidates = envelope.validate_candidates()
        except (LLMError, ValidationError) as error:
            if isinstance(error, (LLMResponseError, LLMGenerationInterruptedError)):
                metadata = error.metadata
            error_code, issue = _llm_error(error)
            diagnostics.record("llm", error_code, issue, window, span)
            output = None
        if invalid_candidates:
            error_code = "llm_invalid_schema"
            diagnostics.record("llm", error_code, INVALID, window, span)
        chunks.append(
            ChunkTrace(
                window.start,
                window.end,
                perf_counter() - call_start,
                metadata=metadata,
                raw=output if capture_raw else None,
                error=error_code,
                invalid_candidates=invalid_candidates,
            )
        )
        if (
            metadata is not None
            and metadata.input_tokens is not None
            and metadata.input_tokens > CONTEXT_TOKENS - GENERATION_TOKENS
        ):
            diagnostics.record("llm", "observed_input_budget_overrun", INCOMPLETE, window, span)
        mentions, lexical_mentions, claims = _window_candidates(
            document,
            window,
            output
            if output is not None
            else RawExtraction(entities=(), attributes=(), relations=()),
            diagnostics,
        )
        return mentions, lexical_mentions, claims

    async def analyze(self, input: InputData) -> AnalysisResult:
        result, _ = await self.analyze_with_trace(input)
        return result

    async def analyze_with_trace(
        self,
        input: InputData,
        *,
        capture_raw: bool = False,
    ) -> tuple[AnalysisResult, AnalysisTrace]:
        started = perf_counter()
        input = InputData.model_validate(input)
        document = Document.read(input.input_id, input.text)
        diagnostics = Diagnostics()
        for span in document.suspicious:
            diagnostics.record("semantics", "suspected_instruction", INCOMPLETE, span=span)
        rules = rule_candidates(input.input_id, input.text)
        windows, covered = (
            split_document(document, self._max_llm_calls)
            if input.text.strip()
            else ((), len(input.text))
        )

        chunks = []
        llm_mentions = defaultdict(set)
        source_mentions = {}
        verified_claims = set()
        for index, window in enumerate(windows):
            local = Diagnostics()
            mentions, lexical_mentions, claims = await self._extract_window(
                document, window, local, chunks, capture_raw)
            retry_windows = _independent_retry_windows(document, window, local)
            remaining = len(windows) - index - 1
            if (retry_windows and not document.suspicious
                    and len(chunks) + len(retry_windows) + remaining <= self._max_llm_calls):
                retry = Diagnostics()
                retry_mentions = defaultdict(set)
                retry_lexical = {}
                retry_claims = set()
                for part in retry_windows:
                    rm, rl, rc = await self._extract_window(document, part, retry, chunks, capture_raw)
                    retry_lexical.update(rl)
                    for source, kinds in rm.items():
                        retry_mentions[source].update(kinds)
                    retry_claims.update(rc)
                if _retry_preserves_proofs(document, window, rules, mentions, lexical_mentions,
                                           claims, retry_mentions, retry_lexical, retry_claims, retry):
                    for proof in retry_claims:
                        retry.findings[Finding("independent_clause_retry", proof.evidence, "recovered",
                                               "relation" if proof.value is None else "attribute")] = None
                    local = retry
                    mentions, lexical_mentions, claims = retry_mentions, retry_lexical, retry_claims
                else:
                    # A failed retry cannot erase the original failure.
                    local.issues.update(retry.issues)
                    local.rejections.update(retry.rejections)
            diagnostics.issues.update(local.issues)
            diagnostics.rejections.update(local.rejections)
            diagnostics.findings.update(local.findings)
            source_mentions.update(lexical_mentions)
            for source, kinds in mentions.items():
                llm_mentions[source].update(kinds)
            verified_claims.update(claims)
        if covered < len(input.text):
            chunks.append(ChunkTrace(covered, len(input.text), error="unprocessed"))
            diagnostics.record(
                "chunking", "call_limit", INCOMPLETE, span=document.span(covered, len(input.text))
            )

        rule_types = {**source_mentions, **{item.source_span: item.kind for item in rules}}
        accepted_types = _choose_types(llm_mentions, rule_types, diagnostics)
        claims = _eligible_claims(verified_claims, accepted_types, diagnostics)
        supported_contexts = {document.context(item.evidence.start) for item in claims}
        for span in plausible_claim_contexts(document, supported_contexts):
            diagnostics.record("semantics", "claim_not_verified", INCOMPLETE, span=span)
        mentions, entities, entity_ids, alias_rejections = resolve(
            document, accepted_types, _identifiers(claims)
        )
        for span in alias_rejections:
            diagnostics.record("resolution", "unresolved_alias", INCOMPLETE, span=span)
        statements = tuple(_statement(claim, entity_ids) for claim in claims)
        status = AnalysisStatus.SUCCESS
        if diagnostics.issues:
            status = AnalysisStatus.PARTIAL if entities else AnalysisStatus.FAILED
        result = AnalysisResult(
            input=input,
            metadata=AnalysisMetadata(
                analysis_id=uuid4(), analyzer="information_extraction", analyzer_version="1.7.8"
            ),
            status=status,
            issues=tuple(diagnostics.issues),
            mentions=tuple(mentions.values()),
            entities=entities,
            statements=statements,
        )
        normalizations = {
            NormalizationTrace(item.source_span, item.normalized_value) for item in rules
        }
        normalizations.update(
            NormalizationTrace(item.target, item.value) for item in claims if item.value is not None
        )
        confirmed_findings = {
            (claim.evidence, "relation" if claim.value is None else "attribute") for claim in claims
        }
        trace = AnalysisTrace(
            chunks=tuple(chunks),
            rule_candidates=rules,
            normalizations=tuple(
                sorted(
                    normalizations,
                    key=lambda item: (
                        item.source_span.start,
                        item.source_span.end,
                        str(item.normalized_value),
                    ),
                )
            ),
            rejections=tuple(diagnostics.rejections),
            stages=_stages(diagnostics, bool(windows), bool(input.text.strip())),
            elapsed_seconds=perf_counter() - started,
            llm_calls=sum(c.error != "unprocessed" for c in chunks),
            mentions=tuple(
                MentionTrace(
                    mention.mention_id,
                    tuple(
                        name
                        for name, active in (
                            ("rule", span in rule_types),
                            ("llm", accepted_types[span] in llm_mentions.get(span, ())),
                        )
                        if active
                    ),
                )
                for span, mention in mentions.items()
            ),
            findings=tuple(
                sorted(
                    (
                        finding
                        for finding in diagnostics.findings
                        if (finding.source_span, finding.kind) in confirmed_findings
                    ),
                    key=lambda finding: (
                        finding.source_span.start,
                        finding.source_span.end,
                        finding.reason,
                        finding.kind,
                    ),
                )
            ),
        )
        return result, trace
