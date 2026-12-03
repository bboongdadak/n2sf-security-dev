"""Source-only recovery and admission boundaries for explicit Korean statements."""

from pathlib import Path

import pytest
from test_extraction_analysis import EMPTY, analyze, entity, surfaces

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisStatus,
    StatementCertainty,
    StatementPolarity,
)
from security_engine.engines.classification import ClassificationPolicy, SecurityGrade, classify

OWNER = "유리강 시스템"
DATE = "2043년 11월 21일"
SCHEDULE = f"{OWNER}의 정기 점검 일정은 {DATE}"
IP = "192.0.2.46"
IP_OWNER = "가상정보시스템"
SYSTEM_IP = f"{IP_OWNER}의 IP 주소는 {IP}"


def _surface(source, span):
    return source[span.start : span.end]


@pytest.fixture
def prototype_policy():
    path = Path(__file__).resolve().parents[2] / "policies/classification/prototype.json"
    policy = ClassificationPolicy.model_validate_json(path.read_bytes())
    return policy.model_copy(update={"organization_id": "SYNTHETIC-ORG"})


@pytest.mark.parametrize(
    "source",
    [
        f"{SYSTEM_IP}이다.",
        f"{IP_OWNER}의 아이피 주소는 {IP}이다.",
        f"{IP_OWNER}의 아이피주소는 {IP}이다.",
        f"{SYSTEM_IP} 이다.",
        f"{IP_OWNER} IP 주소는 {IP}이다.",
        f"{IP_OWNER}\t아이피 주소는 {IP}\t입니다.",
    ],
)
def test_named_system_ip_is_recovered_without_a_model_candidate(source, prototype_policy):
    analysis, trace, _ = analyze(source, EMPTY)

    (claim,) = analysis.statements
    assert analysis.status is AnalysisStatus.SUCCESS
    assert claim.predicate == "ip_address"
    assert claim.object.value == IP
    assert _surface(source, claim.source_spans[0]) == source
    owner = next(item for item in analysis.entities if item.entity_id == claim.subject.entity_id)
    (owner_mention,) = (m for m in analysis.mentions if m.mention_id in owner.mention_ids)
    assert owner.entity_type == "information_system"
    assert _surface(source, owner_mention.source_span) == IP_OWNER
    assert trace.findings[0].reason == "llm_candidate_missing"

    result = classify(analysis, prototype_policy)
    assert result.recommended_grade is SecurityGrade.S
    assert not result.review_required
    (evidence,) = result.evidence
    assert evidence.rule_id == "internal-system-ip"
    assert evidence.source_spans == claim.source_spans


@pytest.mark.parametrize(
    "ending",
    ["이 아니다.", "이라고 가정한다.", "일 가능성이 있다.", " 이 아니다."],
)
def test_nonasserted_system_ip_is_not_sensitive(ending, prototype_policy):
    analysis, _, _ = analyze(f"{SYSTEM_IP}{ending}", EMPTY)

    (claim,) = analysis.statements
    assert claim.predicate == "ip_address"
    result = classify(analysis, prototype_policy)
    assert result.recommended_grade is None
    assert result.review_required


@pytest.mark.parametrize(
    "source",
    [
        f"IP 주소는 {IP}이다.",
        f"두 시스템의 IP 주소는 {IP}이다.",
        f"가상장치의 IP 주소는 {IP}이다.",
        f"{SYSTEM_IP}이다?",
        f"{IP_OWNER}의 IP 주소는 192.0.2.999이다.",
    ],
)
def test_incomplete_or_ambiguous_system_ip_is_not_recovered(source):
    analysis, _, _ = analyze(source, EMPTY)

    assert not analysis.statements


@pytest.mark.parametrize(
    "source",
    [
        f"아이피 주소는 {IP} 이다.",
        f"내 아이피 주소는 {IP} 이다.",
        f"가상대학교 아이피 주소는 {IP} 이다.",
        f"두 시스템 아이피 주소는 {IP} 이다.",
        f"{IP_OWNER} 및 다른 시스템 아이피 주소는 {IP} 이다.",
        f"{IP_OWNER}\n아이피 주소는 {IP} 이다.",
        f"{IP_OWNER} 아이피 주소는 192.0.2.999 이다.",
    ],
)
def test_ip_language_variants_still_require_an_explicit_system(source, prototype_policy):
    analysis, _, _ = analyze(source, EMPTY)

    assert not analysis.statements
    result = classify(analysis, prototype_policy)
    assert result.recommended_grade is None
    assert result.review_required


def test_omitted_genitive_does_not_override_an_explicit_type_conflict(prototype_policy):
    source = f"{IP_OWNER} 아이피 주소는 {IP} 이다."
    response = {**EMPTY, "entities": [entity(IP_OWNER, "organization")]}

    analysis, _, _ = analyze(source, response)

    assert not analysis.statements
    assert classify(analysis, prototype_policy).recommended_grade is None


@pytest.mark.parametrize(
    "owner",
    [
        "일부 시스템",
        "다른시스템",
        "어느시스템",
        "임의시스템",
        "내부 시스템",
        "외부시스템",
        "장미시스템-연꽃시스템",
    ],
)
def test_recovery_does_not_treat_generic_or_combined_system_labels_as_names(owner):
    analysis, _, _ = analyze(f"{owner}의 IP 주소는 {IP}이다.", EMPTY)

    assert not analysis.statements


def test_missing_operations_claim_is_recovered_from_named_roles_without_a_model_candidate():
    source = "산새기록관리부는 여울 시스템을 운영한다."
    result, trace, requests = analyze(source, EMPTY)

    (statement,) = result.statements
    assert statement.predicate == "operates"
    assert [
        (label, item.entity_type)
        for label, item in zip(surfaces(result), result.mentions, strict=True)
    ] == [
        ("산새기록관리부", "department"),
        ("여울 시스템", "information_system"),
    ]
    assert statement.subject.entity_id == result.entities[0].entity_id
    assert statement.object.entity_id == result.entities[1].entity_id
    assert _surface(source, statement.source_spans[0]) == source
    assert trace.findings[0].reason == "llm_candidate_missing"
    assert trace.llm_calls == len(requests) == 1


@pytest.mark.parametrize(
    ("ending", "state"),
    [
        ("이다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False)),
        ("이 아니다.", (StatementPolarity.NEGATIVE, StatementCertainty.CERTAIN, False)),
        ("이라고 가정한다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, True)),
        ("일 가능성이 있다.", (StatementPolarity.POSITIVE, StatementCertainty.UNCERTAIN, False)),
    ],
)
def test_maintenance_schedule_is_an_attribute_with_exact_source_and_explicit_state(ending, state):
    source = f"확인용 문장이다.\r\n📄 {SCHEDULE}{ending}"
    result, trace, _ = analyze(source, EMPTY)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert claim.object.value == "2043-11-21"
    assert (claim.polarity, claim.certainty, claim.is_hypothetical) == state
    assert _surface(source, claim.source_spans[0]) == f"📄 {SCHEDULE}{ending}"
    assert [
        (label, item.entity_type)
        for label, item in zip(surfaces(result), result.mentions, strict=True)
    ] == [
        (OWNER, "information_system"),
        (DATE, "date"),
    ]
    assert _surface(source, trace.normalizations[0].source_span) == DATE


@pytest.mark.parametrize(
    "tail", ["점검 업무는 모래빛 팀이 담당한다.", "모래빛 팀은 점검 작업을 담당한다."]
)
def test_complete_task_tail_retains_only_schedule_with_gap_and_agent_mention(tail):
    source = f"{SCHEDULE}이며, {tail}"
    result, trace, _ = analyze(source, EMPTY)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert _surface(source, claim.source_spans[0]) == f"{SCHEDULE}이며"
    assert surfaces(result) == [OWNER, DATE, "모래빛 팀"]
    assert result.issues == (AnalysisIssueCode.INCOMPLETE,)
    (gap,) = trace.rejections
    assert gap.reason == "claim_not_verified"
    assert _surface(source, gap.source_span) == tail


@pytest.mark.parametrize(
    "source",
    [
        f"고장나면 {SCHEDULE}이다.",
        f"비상시 {SCHEDULE}이다.",
        f"비상 시 {SCHEDULE}이다.",
        f"가동 전 {SCHEDULE}이다.",
        f"대략 {SCHEDULE}이다.",
        f"일단 {SCHEDULE}이다.",
        f"'{SCHEDULE}이다'라고 말했다.",
        f"장미시스템·연꽃시스템의 정기 점검 일정은 {DATE}이다.",
        f"{SCHEDULE}이며, 점검 업무는 모르면 갈피 팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 아니면 갈피 팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 갈피팀·보리팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 양팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 두 팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 각 팀이 담당한다.",
        f"{SCHEDULE}이며, 점검 업무는 들빛팀이 담당할 가능성이 있다.",
        f"{SCHEDULE}이며, 점검 업무는 들빛팀이 담당한다고 가정한다.",
        f"{SCHEDULE}이며, 점검 업무는 들빛팀이 담당한다?",
        f"{OWNER}의 예방 정비 일정은 2043년 2월 29일이다.",
        "기록관리부·기술운영부는 우물 시스템을 운영한다.",
        "기록관리부는 문서 시스템·경보 시스템을 운영한다.",
        "기록관리부는 시스템을 운영한다.",
        "빛바랜관리부는 문서 시스템·경보 시스템을 사용한다.",
        "빛바랜관리부는 아니면 우물 시스템을 사용한다.",
        "빛바랜관리부는 두 시스템을 사용한다.",
        "빛바랜관리부는 5개 시스템을 운영한다.",
        "빛바랜관리부는 세가지 시스템을 운영한다.",
        "빛바랜관리부는 양쪽 시스템을 운영한다.",
        "빛바랜관리부는 복수 시스템을 운영한다.",
        "빛바랜관리부는 만일 시스템을 운영한다.",
        "빛바랜관리부는 꼭 시스템을 운영한다.",
        "빛바랜관리부는 가끔 시스템을 운영한다.",
        "빛바랜관리부는 해당시스템을 운영한다.",
        "빛바랜관리부는 그시스템을 운영한다.",
        "빛바랜관리부는 동일시스템을 운영한다.",
        "빛바랜관리부는 같은시스템을 운영한다.",
        "기록관리부ㆍ기술운영부는 우물 시스템을 운영한다.",
        f"세곳 시스템의 정기 점검 일정은 {DATE}이다.",
        f"{SCHEDULE}이며, 점검 업무는 양측 팀이 담당한다.",
        "빛바랜관리부는 가람 복구 시스템을 사용하고 문서 시스템·경보 시스템을 운영한다.",
        f"고장나면 {OWNER}의 일정은 {DATE}이며, 점검 업무는 갈피팀이 담당한다.",
        f"장미시스템·연꽃시스템의 일정은 {DATE}이며, 점검 업무는 갈피팀이 담당한다.",
        f"두 시스템의 일정은 {DATE}이며, 점검 업무는 갈피팀이 담당한다.",
    ],
)
def test_new_recovery_withholds_contextual_coordinated_and_incomplete_cases(source):
    result, trace, _ = analyze(source, EMPTY)

    assert not result.statements
    assert not trace.findings
    assert AnalysisIssueCode.INCOMPLETE in result.issues


def test_model_type_conflict_cannot_supply_a_maintenance_owner_of_another_kind():
    source = f"{SCHEDULE}이다."
    output = {**EMPTY, "entities": [entity(OWNER, "organization")]}
    result, _, _ = analyze(source, output)
    assert not result.statements
