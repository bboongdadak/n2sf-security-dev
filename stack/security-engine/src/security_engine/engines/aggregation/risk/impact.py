"""Versioned comparison of attested observations in a common assessment frame."""

from collections.abc import Callable, Iterable
from datetime import datetime

from .ledger import LedgerRecord
from .models import (
    CombinationOutputReference,
    ExtentBinding,
    ImpactAxis,
    ImpactAxisResult,
    ImpactChange,
    ImpactContext,
    ImpactEvidence,
    ImpactFactKind,
    ImpactStandard,
    LedgerReference,
    VersionReference,
)


def _exposure_stage(axis: ImpactAxis, observations: Iterable[ImpactEvidence]) -> int | None:
    # The vocabulary describes an observed effect in the approved comparison unit.
    stages = {
        "no_workflow_change": 0,
        "single_case_rerouted": 1,
        "team_workflow_restricted": 2,
        "critical_workflow_suspended": 3,
    }
    values = set()
    for evidence in observations:
        for fact in evidence.facts:
            if fact.axis is not axis:
                continue
            if fact.kind is not ImpactFactKind.BUSINESS_EFFECT or fact.fact_id != "exposure-effect":
                return None
            level = stages.get(fact.qualitative_value)
            if level is None:
                return None
            values.add(level)
    return values.pop() if len(values) == 1 else None


_REGISTRY = {
    (
        VersionReference(identifier="training-exposure-impact", version=1),
        "training-team-information",
        "information_exposure",
    ): _exposure_stage,
}


def compare_impact(
    standard: ImpactStandard,
    subject: str,
    participants: tuple[ExtentBinding, ...],
    output: CombinationOutputReference,
    records: Iterable[LedgerRecord],
    charge: Callable[[int], None],
    *,
    valid_since: datetime,
) -> tuple[tuple[ImpactAxisResult, ...], tuple[LedgerReference, ...]]:
    comparator = _REGISTRY.get((standard.comparator, standard.unit_id, standard.threat_event))
    frames: dict[ImpactContext, dict[ExtentBinding | None, list[ImpactEvidence]]] = {}
    references = []
    expected = frozenset(participants)
    for record in records:
        charge(1)
        evidence = record.value
        assert isinstance(evidence, ImpactEvidence)
        if (
            evidence.context.subject_id != subject
            or evidence.context.standard != standard
            or evidence.context.assessed_at < valid_since
        ):
            continue
        if evidence.individual not in expected and evidence.combined != output:
            continue
        frame = frames.setdefault(evidence.context, {})
        frame.setdefault(evidence.individual, []).append(evidence)
        references.append(record.issuance.reference)

    # Multiple current frames cannot supply each other's missing observations.
    frame = next(iter(frames.values())) if len(frames) == 1 else {}
    results = []
    for axis in standard.axes:
        values = {}
        for participant in (*participants, None):
            observations = frame.get(participant, ())
            charge(1 + sum(len(evidence.facts) for evidence in observations))
            values[participant] = comparator(axis, observations) if comparator else None
        individual = tuple(values[participant] for participant in participants)
        baseline = (
            max(value for value in individual if value is not None)
            if (individual and all(value is not None for value in individual))
            else None
        )
        after = values[None]
        if baseline is None or after is None:
            change = ImpactChange.UNDETERMINED
        elif after > baseline:
            change = ImpactChange.INCREASED
        elif after < baseline:
            change = ImpactChange.DECREASED
        else:
            change = ImpactChange.UNCHANGED
        results.append(ImpactAxisResult(axis=axis, baseline=baseline, after=after, change=change))
    return tuple(results), tuple(dict.fromkeys(references))
