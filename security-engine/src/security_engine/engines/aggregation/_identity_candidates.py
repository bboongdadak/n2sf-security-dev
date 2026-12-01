"""Index identity evidence and evaluate independently supported candidate pairs."""

from collections import defaultdict
from collections.abc import Hashable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import combinations
from unicodedata import normalize
from uuid import UUID

from security_engine.core.extraction.vocabulary import (
    RELATIONS,
    normalize_predicate,
    normalize_type,
)
from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EntityReference,
    IdentifierAssertionReference,
    IdentityIssue,
    IdentityReason,
    IdentityStatementReference,
    IdentitySupport,
    MentionEvidenceReference,
    ScopeKey,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)

type Anchor = tuple[str, str, str]
type LocalEntityKey = tuple[EntityEvidenceKind, UUID, UUID, UUID]
type Pair = tuple[int, int]
type ContextKey = tuple[str, str, str, tuple[str, ...]]

_MAX_NAME_LENGTH = 256


class EvidenceLimitReached(Exception):
    def __init__(self, issue: IdentityIssue = IdentityIssue.EVIDENCE_LIMIT) -> None:
        self.issue = issue


@dataclass(slots=True)
class EvidenceBudget:
    remaining: int

    def add(self, count: int = 1) -> None:
        self.remaining -= count
        if self.remaining < 0:
            raise EvidenceLimitReached


def normalize_identity_name(value: str) -> str:
    """Produce a blocking key without removing punctuation, accents, or word breaks."""
    return normalize("NFC", " ".join(value.casefold().split()))


def _type_key(value: str) -> str:
    text = normalize_identity_name(value)
    recognized = normalize_type(text)
    return recognized.value if recognized is not None else text


@dataclass(frozen=True, slots=True)
class Source:
    operation_id: UUID
    kind: EntityEvidenceKind
    analysis: AnalysisResult = field(repr=False)

    def reference(self, scope: ScopeKey, entity_id: UUID) -> CrossInputEntityReference:
        return CrossInputEntityReference(
            scope=scope,
            operation_id=self.operation_id,
            input_id=self.analysis.input.input_id,
            analysis_id=self.analysis.metadata.analysis_id,
            entity_id=entity_id,
            kind=self.kind,
        )


@dataclass(slots=True, repr=False)
class Appearance:
    entity_type: str
    complete: bool
    references: list[CrossInputEntityReference] = field(default_factory=list)
    mentions: list[MentionEvidenceReference] = field(default_factory=list)
    names: dict[str, list[MentionEvidenceReference]] = field(default_factory=dict)
    raw_ids: set[tuple[str, str]] = field(default_factory=set)
    anchors: dict[Anchor, list[IdentifierAssertionReference]] = field(default_factory=dict)
    contexts: dict[ContextKey, dict[StatementPolarity, list[IdentityStatementReference]]] = field(
        default_factory=dict
    )

    @property
    def reference(self) -> CrossInputEntityReference:
        return self.references[0]


def collect_appearances(
    scope: ScopeKey,
    sources: tuple[Source, ...],
    assertions: tuple[VerifiedIdentifier, ...],
    budget: EvidenceBudget,
) -> tuple[list[Appearance], bool]:
    seen: dict[LocalEntityKey, Appearance] = {}
    by_reference: dict[CrossInputEntityReference, Appearance] = {}
    operations = {(source.kind, source.operation_id) for source in sources}
    kinds = {source.kind for source in sources}
    for source in sources:
        analysis = source.analysis
        budget.add(len(analysis.mentions))
        mentions = {mention.mention_id: mention for mention in analysis.mentions}
        for entity in analysis.entities:
            budget.add()
            ref = source.reference(scope, entity.entity_id)
            key = (source.kind, ref.input_id, ref.analysis_id, ref.entity_id)
            item = seen.get(key)
            if item is None:
                budget.add(len(entity.identifiers))
                item = Appearance(
                    entity_type=_type_key(entity.entity_type),
                    complete=analysis.status is AnalysisStatus.SUCCESS,
                    raw_ids={(raw.namespace, raw.value) for raw in entity.identifiers},
                )
                seen[key] = item
            item.references.append(ref)
            by_reference[ref] = item
            for mention_id in entity.mention_ids:
                budget.add()
                mention = mentions[mention_id]
                span = mention.source_span
                evidence = MentionEvidenceReference(
                    entity=ref, mention_id=mention_id, source_span=span
                )
                item.mentions.append(evidence)
                if _type_key(mention.entity_type) != item.entity_type:
                    continue
                if span.end - span.start > _MAX_NAME_LENGTH:
                    raise EvidenceLimitReached(IdentityIssue.NAME_LIMIT)
                name = normalize_identity_name(analysis.input.text[span.start : span.end])
                if name:
                    item.names.setdefault(name, []).append(evidence)

    unavailable_assertion = False
    for assertion in assertions:
        if assertion.entity.kind not in kinds:
            continue
        budget.add()
        item = by_reference.get(assertion.entity)
        if item is None:
            unavailable_assertion |= (
                assertion.entity.kind,
                assertion.entity.operation_id,
            ) in operations
            continue
        anchor = (assertion.issuer, assertion.namespace, assertion.value)
        item.anchors.setdefault(anchor, []).append(
            IdentifierAssertionReference(
                assertion_id=assertion.assertion_id, entity=assertion.entity
            )
        )

    for source in sources:
        for statement in source.analysis.statements:
            predicate = normalize_predicate(normalize_identity_name(statement.predicate))
            if (
                statement.origin is not StatementOrigin.EXTRACTED
                or statement.certainty is not StatementCertainty.CERTAIN
                or statement.is_hypothetical
                or predicate not in RELATIONS
                or not isinstance(statement.object, EntityReference)
                or statement.subject.entity_id == statement.object.entity_id
            ):
                continue
            left = source.reference(scope, statement.subject.entity_id)
            right = source.reference(scope, statement.object.entity_id)
            for direction, ref, other in (("out", left, right), ("in", right, left)):
                item = by_reference[ref]
                neighbor = by_reference[other]
                evidence = IdentityStatementReference(
                    entity=ref, statement_id=statement.statement_id
                )
                for key in _context_keys(direction, predicate.value, neighbor):
                    budget.add()
                    item.contexts.setdefault(key, {}).setdefault(statement.polarity, []).append(
                        evidence
                    )
    return list(seen.values()), unavailable_assertion


def _context_keys(direction: str, predicate: str, neighbor: Appearance) -> Iterator[ContextKey]:
    for name in neighbor.names:
        yield direction, predicate, neighbor.entity_type, ("name", name)
    for anchor in neighbor.anchors:
        yield direction, predicate, neighbor.entity_type, ("anchor", *anchor)


def distinct_sources(left: Appearance, right: Appearance) -> bool:
    return (
        left.reference.input_id != right.reference.input_id
        and left.reference.analysis_id != right.reference.analysis_id
    )


def candidate_pairs(
    items: list[Appearance], limit: int, budget: EvidenceBudget
) -> set[Pair] | None:
    """Deduplicate the union of blocking keys; abandon assessment if truncated."""
    index: dict[tuple[Hashable, ...], list[int]] = defaultdict(list)
    for i, item in enumerate(items):
        for name in item.names:
            index["name", item.entity_type, name].append(i)
        for raw_id in item.raw_ids:
            index["raw_id", item.entity_type, raw_id].append(i)
        for anchor in item.anchors:
            index["anchor", anchor].append(i)
        for context in item.contexts:
            index["context", item.entity_type, context].append(i)

    pairs: set[Pair] = set()
    for key, bucket in index.items():
        is_anchor_block = key[0] == "anchor"
        groups: dict[UUID, list[int]] = defaultdict(list)
        for i in bucket:
            groups[items[i].reference.input_id].append(i)
        for first, second in combinations(groups.values(), 2):
            for left in first:
                for right in second:
                    if is_anchor_block or distinct_sources(items[left], items[right]):
                        budget.add()
                        pair = (min(left, right), max(left, right))
                        pairs.add(pair)
                        if len(pairs) > limit:
                            return None
        if is_anchor_block:
            for group in groups.values():
                for pair in combinations(group, 2):
                    budget.add()
                    pairs.add(pair)
                    if len(pairs) > limit:
                        return None
    return pairs


def conflicting_anchors(left: Appearance, right: Appearance) -> set[Anchor]:
    values: dict[tuple[str, str], set[str]] = defaultdict(set)
    for issuer, namespace, value in left.anchors.keys() | right.anchors.keys():
        values[issuer, namespace].add(value)
    return {
        (issuer, namespace, value)
        for (issuer, namespace), options in values.items()
        if len(options) > 1
        for value in options
    }


def _unique[T](items: Iterable[T]) -> tuple[T, ...]:
    return tuple(dict.fromkeys(items))


def _assertion_support(
    reason: IdentityReason,
    anchors: set[Anchor],
    left: Appearance,
    right: Appearance,
    budget: EvidenceBudget,
) -> IdentitySupport:
    assertions = []
    for appearance in (left, right):
        for anchor in sorted(anchors):
            refs = appearance.anchors.get(anchor, ())
            budget.add(len(refs))
            assertions.extend(refs)
    return IdentitySupport(
        reason=reason,
        assertions=_unique(assertions),
    )


def _context_support(
    left: Appearance, right: Appearance, budget: EvidenceBudget
) -> Iterator[IdentitySupport]:
    shared = []
    opposed = []
    for key in sorted(left.contexts.keys() & right.contexts.keys()):
        left_statements = left.contexts[key]
        right_statements = right.contexts[key]
        for left_sign, left_refs in left_statements.items():
            for right_sign, right_refs in right_statements.items():
                budget.add(len(left_refs) + len(right_refs))
                target = shared if left_sign is right_sign else opposed
                target.extend(left_refs)
                target.extend(right_refs)
    if shared:
        yield IdentitySupport(reason=IdentityReason.SHARED_CONTEXT, statements=_unique(shared))
    if opposed:
        yield IdentitySupport(reason=IdentityReason.OPPOSED_CONTEXT, statements=_unique(opposed))


def assess_pair(
    left: Appearance, right: Appearance, budget: EvidenceBudget
) -> tuple[IdentitySupport, ...]:
    for item in (left, right):
        budget.add(len(item.names) + len(item.raw_ids) + len(item.anchors) + len(item.contexts))
    support = []
    names = left.names.keys() & right.names.keys()
    if names:
        mentions = []
        for appearance in (left, right):
            for name in sorted(names):
                refs = appearance.names[name]
                budget.add(len(refs))
                mentions.extend(refs)
        support.append(
            IdentitySupport(
                reason=IdentityReason.SHARED_NAME,
                mentions=_unique(mentions),
            )
        )
    if left.raw_ids & right.raw_ids:
        support.append(IdentitySupport(reason=IdentityReason.UNVERIFIED_IDENTIFIER))
    shared = left.anchors.keys() & right.anchors.keys()
    if shared:
        support.append(
            _assertion_support(IdentityReason.VERIFIED_IDENTIFIER, shared, left, right, budget)
        )
    conflicts = conflicting_anchors(left, right)
    if conflicts:
        support.append(
            _assertion_support(IdentityReason.IDENTIFIER_COLLISION, conflicts, left, right, budget)
        )
    if left.entity_type != right.entity_type:
        support.append(IdentitySupport(reason=IdentityReason.TYPE_MISMATCH))
    if not left.complete or not right.complete:
        support.append(IdentitySupport(reason=IdentityReason.INCOMPLETE_ENDPOINT))
    support.extend(_context_support(left, right, budget))
    if not shared:
        support.append(IdentitySupport(reason=IdentityReason.INSUFFICIENT_EVIDENCE))
    return tuple(support)
