"""Issue synthetic identifiers only from exact visible registry annotations."""

import re
from unicodedata import category
from uuid import uuid5

from security_engine.core.models import (
    AnalysisResult,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EvidenceSnapshot,
    ExposureReceipt,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    PendingExposure,
    VerifiedIdentifier,
)

from .phase69_natural_corpus import CorpusCase, PilotInputError

_REGISTRATION = re.compile(r"\(등록번호 ([^\s()]{1,100})\)")


def _registered_marks(source: str, start: int, end: int) -> tuple[tuple[str, str], ...]:
    if start:
        previous = source[start - 1]
        if previous.isalnum() or previous in "_-" or category(previous).startswith("M"):
            return ()
    included = _REGISTRATION.search(source, start, end)
    name_end = included.start() if included is not None else end
    match = _REGISTRATION.match(source, name_end)
    if match is None:
        return ()
    name = source[start:name_end]
    mark_ends = {name_end}
    values = []
    while match is not None:
        values.append((name, match[1]))
        cursor = match.end()
        mark_ends.add(cursor)
        while cursor < len(source) and (source[cursor] == "\t" or category(source[cursor]) == "Zs"):
            cursor += 1
        match = _REGISTRATION.match(source, cursor)
    return tuple(values) if end in mark_ends else ()


def _issue_for_analysis(
    namespace: IdentifierNamespace,
    authorized: frozenset[tuple[str, str]],
    analysis: AnalysisResult | None,
    occurrence: PendingExposure | ExposureReceipt,
    kind: EntityEvidenceKind,
) -> list[VerifiedIdentifier]:
    if analysis is None:
        return []
    mentions = {item.mention_id: item for item in analysis.mentions}
    source = analysis.input.text
    assertions: list[VerifiedIdentifier] = []
    for entity in analysis.entities:
        marks = set()
        for mention_id in entity.mention_ids:
            span = mentions[mention_id].source_span
            marks.update(_registered_marks(source, span.start, span.end))
        if len(marks) != 1 or not marks <= authorized:
            continue
        _, value = next(iter(marks))
        assertions.append(
            VerifiedIdentifier(
                assertion_id=uuid5(occurrence.event_id, str(entity.entity_id)),
                entity=CrossInputEntityReference(
                    scope=occurrence.scope,
                    operation_id=occurrence.operation_id,
                    input_id=analysis.input.input_id,
                    analysis_id=analysis.metadata.analysis_id,
                    entity_id=entity.entity_id,
                    kind=kind,
                ),
                issuer=namespace.issuer,
                namespace=namespace.namespace,
                value=value,
            )
        )
    return assertions


def registry_authority(
    case: CorpusCase, pending: PendingExposure, history: EvidenceSnapshot
) -> IdentityAuthoritySnapshot | None:
    """Attest only this case's exact current input and confirmed same-scope occurrences."""
    if history.token is None:
        return None
    scope = pending.scope
    if (
        history.token.scope != scope
        or case.scope.model_dump() != scope.model_dump(exclude={"recipient_scope_id"})
        or scope.recipient_scope_id not in {turn.recipient_scope_id for turn in case.turns}
    ):
        raise PilotInputError("registry_scope_mismatch")
    namespace = IdentifierNamespace(issuer=case.registry.issuer, namespace=case.registry.namespace)
    authorized = frozenset((entry.name, entry.code) for entry in case.registry.entries)
    assertions = []
    for record in history.confirmed:
        receipt = record.receipt
        analysis = record.analysis
        if (
            receipt.scope != scope
            or receipt.state is not ExposureState.SENT_CONFIRMED
            or receipt.operation_id == pending.operation_id
            or receipt.observed_at >= pending.observed_at
            or receipt.actual_input_id != record.input.input_id
            or receipt.actual_analysis_id
            != (analysis.metadata.analysis_id if analysis is not None else None)
            or receipt.actual_analysis_status != (analysis.status if analysis is not None else None)
            or (analysis is not None and analysis.input != record.input)
        ):
            raise PilotInputError("registry_history_mismatch")
        assertions.extend(
            _issue_for_analysis(
                namespace, authorized, analysis, receipt, EntityEvidenceKind.CONFIRMED
            )
        )
    assertions.extend(
        _issue_for_analysis(
            namespace, authorized, pending.analysis, pending, EntityEvidenceKind.PENDING
        )
    )
    return IdentityAuthoritySnapshot(
        scope=scope,
        revision=uuid5(pending.event_id, f"{history.token.epoch}/{history.token.version}"),
        namespaces=(namespace,),
        assertions=tuple(assertions),
    )
