"""Conditions cannot become claim participants by being absorbed into a name."""

import pytest
from test_extraction_analysis import EMPTY, analyze, entity, relation, surfaces

from security_engine.core.models import AnalysisIssueCode, AnalysisStatus

AGENT = "물결 팀"
TARGET = "별빛 프로젝트"


@pytest.mark.parametrize(
    "prefix",
    [
        "고장나면",
        "허용되면",
        "있으면",
        "비상 시",
        "비상시",
        "장애 발생 시",
        "요청 시",
        "필요시",
        "필요 시",
        "가능시",
        "가능 시",
    ],
)
@pytest.mark.parametrize("proposal", ["entities", "raw", "absorbed_raw"])
def test_conditional_prefix_is_not_a_responsibility_subject(prefix, proposal):
    source = f"{prefix} {AGENT}은 {TARGET}를 담당한다."
    subject = f"{prefix} {AGENT}" if proposal == "absorbed_raw" else AGENT
    output = {
        **EMPTY,
        "entities": [entity(subject, "department"), entity(TARGET, "project")],
    }
    if proposal != "entities":
        output["relations"] = [
            relation(source, subject=subject, target=TARGET, predicate="responsible_for")
        ]
    result, trace, _ = analyze(source, output)

    assert not result.statements
    assert result.status is AnalysisStatus.PARTIAL
    assert AnalysisIssueCode.INCOMPLETE in result.issues
    reasons = {item.reason for item in trace.rejections}
    assert "claim_not_verified" in reasons
    if proposal != "entities":
        assert "unsupported_semantics" in reasons


@pytest.mark.parametrize("proposal", [False, True])
@pytest.mark.parametrize("target", ["고장나면 복구 시스템", "비상 시 복구 시스템"])
def test_condition_cannot_be_absorbed_into_object_name(target, proposal):
    source = f"{AGENT}은 {target}을 사용한다."
    output = {
        **EMPTY,
        "entities": [entity(AGENT, "department"), entity(target, "information_system")],
    }
    if proposal:
        output["relations"] = [relation(source, subject=AGENT, target=target, predicate="uses")]
    result, trace, _ = analyze(source, output)

    assert not result.statements
    assert AnalysisIssueCode.INCOMPLETE in result.issues
    assert "claim_not_verified" in {item.reason for item in trace.rejections}


@pytest.mark.parametrize(
    ("subject", "target"),
    [
        ("가람 복구 팀", "가람 복구 시스템"),
        ("비상 대응 팀", "화면 표시 시스템"),
        ("서울 시 관제 팀", "서울 시 관제 시스템"),
        ("가람 복구 팀", "도면 관리 시스템"),
        ("가람 복구 팀", "표면 검사 시스템"),
    ],
)
@pytest.mark.parametrize("proposal", [False, True])
def test_nominal_compound_names_remain_available(subject, target, proposal):
    source = f"{subject}은 {target}을 사용한다."
    output = {
        **EMPTY,
        "entities": [entity(subject, "department"), entity(target, "information_system")],
    }
    if proposal:
        output["relations"] = [relation(source, subject=subject, target=target, predicate="uses")]
    result, _, _ = analyze(source, output)

    (claim,) = result.statements
    assert claim.predicate == "uses"
    assert surfaces(result) == [subject, target]
    assert claim.subject.entity_id == result.entities[0].entity_id
    assert claim.object.entity_id == result.entities[1].entity_id


def test_quoted_condition_is_not_recovered_as_a_fact():
    source = f"'비상 시 {AGENT}은 {TARGET}를 담당한다'라고 말했다."
    output = {
        **EMPTY,
        "entities": [entity(AGENT, "department"), entity(TARGET, "project")],
        "relations": [relation(source, subject=AGENT, target=TARGET, predicate="responsible_for")],
    }
    result, trace, _ = analyze(source, output)

    assert not result.statements
    assert result.status is AnalysisStatus.PARTIAL
    assert "unsupported_semantics" in {item.reason for item in trace.rejections}
