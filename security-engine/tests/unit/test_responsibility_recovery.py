"""Recover explicit project responsibility only from two validated model mentions."""

from functools import partial

import pytest
from test_extraction_analysis import EMPTY, analyze, entity, surfaces

from security_engine.core.extraction import analyzer as analyzer_module
from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisStatus,
    StatementCertainty,
    StatementPolarity,
)

SUBJECT = "물결 팀"
TARGET = "별빛 프로젝트"


def mentions(subject=SUBJECT, target=TARGET, subject_type="department", target_type="project"):
    return {
        **EMPTY,
        "entities": [entity(subject, subject_type), entity(target, target_type)],
    }


@pytest.mark.parametrize(
    ("ending", "state"),
    [
        ("한다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False)),
        ("하지 않는다.", (StatementPolarity.NEGATIVE, StatementCertainty.CERTAIN, False)),
        ("한다고 가정한다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, True)),
        ("할 가능성이 있다.", (StatementPolarity.POSITIVE, StatementCertainty.UNCERTAIN, False)),
        (
            "하는지는 알 수 없다.",
            (StatementPolarity.POSITIVE, StatementCertainty.UNKNOWN, False),
        ),
    ],
)
def test_missing_project_responsibility_uses_typed_mentions_and_explicit_statement_state(
    ending, state
):
    sentence = f"📄 {SUBJECT}은 {TARGET}를 담당{ending}"
    source = f"확인용 문장이다.\r\n{sentence}"
    result, trace, requests = analyze(source, mentions())

    (claim,) = result.statements
    assert claim.predicate == "responsible_for"
    assert claim.subject.entity_id == result.entities[0].entity_id
    assert claim.object.entity_id == result.entities[1].entity_id
    assert (claim.polarity, claim.certainty, claim.is_hypothetical) == state
    assert surfaces(result) == [SUBJECT, TARGET]
    assert [source[span.start : span.end] for span in claim.source_spans] == [sentence]
    assert trace.findings[0].reason == "llm_candidate_missing"
    assert trace.llm_calls == len(requests) == 1


def test_organization_can_have_explicit_project_responsibility():
    subject = "솔빛 기관"
    source = f"{subject}은 {TARGET}를 담당한다."
    result, _, _ = analyze(source, mentions(subject=subject, subject_type="organization"))

    (claim,) = result.statements
    assert claim.predicate == "responsible_for"
    assert claim.subject.entity_id == result.entities[0].entity_id
    assert claim.object.entity_id == result.entities[1].entity_id


@pytest.mark.parametrize(
    "output",
    [
        EMPTY,
        {**EMPTY, "entities": [entity(SUBJECT, "department")]},
        {**EMPTY, "entities": [entity(TARGET, "project")]},
        mentions(subject_type="organization"),
        mentions(subject_type="person"),
        mentions(target_type="information_system"),
        {
            **EMPTY,
            "entities": [
                entity(SUBJECT, "department"),
                entity(SUBJECT, "organization"),
                entity(TARGET, "project"),
            ],
        },
        {**EMPTY, "entities": [entity(SUBJECT, "department", 1), entity(TARGET, "project")]},
    ],
)
def test_missing_wrong_or_ambiguous_model_mentions_cannot_prove_responsibility(output):
    source = f"{SUBJECT}은 {TARGET}를 담당한다."
    result, trace, _ = analyze(source, output)

    assert not result.statements
    assert not trace.findings
    assert result.status is not AnalysisStatus.SUCCESS


@pytest.mark.parametrize(
    "source",
    [
        f"고장나면 {SUBJECT}은 {TARGET}를 담당한다.",
        f"비상 시 {SUBJECT}은 {TARGET}를 담당한다.",
        f"'{SUBJECT}은 {TARGET}를 담당한다'라고 말했다.",
        f"{SUBJECT}은 {TARGET}를 담당한다?",
        f"{SUBJECT}은 {TARGET}를 담당할 예정이다.",
        f"{SUBJECT}은 {TARGET}를 담당",
        f"{SUBJECT}은 {TARGET}를 담당한다고 주장한다.",
        f"{SUBJECT}은 {TARGET}를 담당하고 다른 기관이 승인한다.",
    ],
)
def test_ambiguous_or_unbounded_responsibility_is_not_recovered(source):
    result, trace, _ = analyze(source, mentions())

    assert not result.statements
    assert not trace.findings


@pytest.mark.parametrize(
    ("subject", "target"),
    [
        ("두 팀", TARGET),
        ("해당 팀", TARGET),
        ("물결팀·솔빛팀", TARGET),
        ("고장나면 물결팀", TARGET),
        ("비상시 물결팀", TARGET),
        (SUBJECT, "두 프로젝트"),
        (SUBJECT, "별빛프로젝트·달빛프로젝트"),
        (SUBJECT, "해당 프로젝트"),
        (SUBJECT, "프로젝트"),
    ],
)
def test_collective_dependent_or_unnamed_arguments_are_not_recovered(subject, target):
    source = f"{subject}은 {target}를 담당한다."
    result, trace, _ = analyze(source, mentions(subject, target))

    assert not result.statements
    assert not trace.findings


def test_invalid_candidate_is_not_hidden_by_responsibility_recovery():
    source = f"{SUBJECT}은 {TARGET}를 담당한다."
    output = mentions()
    output["relations"] = [{"subject": SUBJECT}]
    result, trace, _ = analyze(source, output)

    (claim,) = result.statements
    assert claim.predicate == "responsible_for"
    assert result.status is AnalysisStatus.PARTIAL
    assert result.issues == (AnalysisIssueCode.INVALID_DATA,)
    assert trace.chunks[0].error == "llm_invalid_schema"


def test_separate_occurrences_preserve_distinct_owner_and_target_coordinates():
    sentence = f"{SUBJECT}은 {TARGET}를 담당한다."
    source = f"{sentence} {sentence}"
    result, _, _ = analyze(source, mentions())

    assert len(result.statements) == 2
    assert surfaces(result) == [SUBJECT, TARGET, SUBJECT, TARGET]
    assert {claim.subject.entity_id for claim in result.statements} == {
        result.entities[0].entity_id,
        result.entities[2].entity_id,
    }
    assert {claim.object.entity_id for claim in result.statements} == {
        result.entities[1].entity_id,
        result.entities[3].entity_id,
    }
    assert sorted(claim.source_spans[0].start for claim in result.statements) == [
        0,
        len(sentence) + 1,
    ]


def test_explicit_recovery_flag_disables_new_responsibility_path(monkeypatch):
    monkeypatch.setattr(
        analyzer_module,
        "recoverable_claims",
        partial(analyzer_module.recoverable_claims, explicit_recovery=False),
    )
    result, trace, _ = analyze(f"{SUBJECT}은 {TARGET}를 담당한다.", mentions())

    assert not result.statements
    assert not trace.findings
