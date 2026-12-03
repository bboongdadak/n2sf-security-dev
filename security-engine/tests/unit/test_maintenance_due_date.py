"""Maintenance due dates retain ownership, source evidence, and statement state."""

import json

import httpx
import pytest
from test_extraction_analysis import EMPTY, analyze, entity, surfaces

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisStatus,
    StatementCertainty,
    StatementPolarity,
)

OWNER = "푸른돌 시스템"
DATE = "2044년 2월 29일"


def test_previously_missed_maintenance_due_date_is_recovered_without_model_candidates():
    source = "물새 시스템의 정비 예정일은 2027년 3월 2일이다."
    result, trace, requests = analyze(source, EMPTY)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert claim.object.value == "2027-03-02"
    assert claim.subject.entity_id == result.entities[0].entity_id
    assert surfaces(result) == ["물새 시스템", "2027년 3월 2일"]
    assert trace.findings[0].reason == "llm_candidate_missing"
    assert trace.llm_calls == len(requests) == 1


@pytest.mark.parametrize("label", ["정비 예정일", "점검 예정 일", "정기 정비 예정일"])
@pytest.mark.parametrize(
    ("ending", "state"),
    [
        ("이다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False)),
        ("이 아니다.", (StatementPolarity.NEGATIVE, StatementCertainty.CERTAIN, False)),
        ("이라고 가정한다.", (StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, True)),
        ("일 가능성이 있다.", (StatementPolarity.POSITIVE, StatementCertainty.UNCERTAIN, False)),
    ],
)
def test_maintenance_due_date_keeps_exact_evidence_owner_and_state(label, ending, state):
    sentence = f"📄 {OWNER}의 {label}은 {DATE}{ending}"
    source = f"확인용 문장이다.\r\n{sentence}"
    result, trace, requests = analyze(source, EMPTY)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert claim.object.value == "2044-02-29"
    assert (claim.polarity, claim.certainty, claim.is_hypothetical) == state
    assert claim.subject.entity_id == result.entities[0].entity_id
    assert surfaces(result) == [OWNER, DATE]
    assert [source[span.start : span.end] for span in claim.source_spans] == [sentence]
    normalized = trace.normalizations[0].source_span
    assert source[normalized.start : normalized.end] == DATE
    assert trace.llm_calls == len(requests) == 1


@pytest.mark.parametrize(
    "source",
    [
        f"{OWNER}의 정비 예정일은 2043년 2월 29일이다.",
        f"'{OWNER}의 정비 예정일은 {DATE}이다'라고 말했다.",
        f"고장나면 {OWNER}의 정비 예정일은 {DATE}이다.",
        f"비상 시 {OWNER}의 정비 예정일은 {DATE}이다.",
        f"장미시스템·연꽃시스템의 정비 예정일은 {DATE}이다.",
        f"두 시스템의 정비 예정일은 {DATE}이다.",
        f"해당 시스템의 정비 예정일은 {DATE}이다.",
        f"{OWNER}의 정비 예정일은 {DATE}이다?",
        f"{OWNER}의 정비 완료일은 {DATE}이다.",
        f"{OWNER}의 정비 기간은 {DATE}이다.",
        f"{OWNER}의 정비 예정일 변경일은 {DATE}이다.",
        f"{OWNER}의 정비 예정일은 {DATE}이며, 점검 업무는 모래빛 팀이 담당할 가능성이 있다.",
        f"{OWNER}의 정비 예정일은 {DATE}이며, 점검 업무는 모래빛 팀이 담당한다고 가정한다.",
        f"{OWNER}의 정비 예정일은 {DATE}이며, 점검 업무는 모래빛 팀이 담당한다?",
    ],
)
def test_maintenance_due_date_does_not_invent_unqualified_schedule(source):
    result, trace, _ = analyze(source, EMPTY)

    assert not result.statements
    assert not trace.findings


@pytest.mark.parametrize(
    "tail", ["점검 업무는 모래빛 팀이 담당한다.", "모래빛 팀은 점검 작업을 담당한다."]
)
def test_maintenance_due_date_preserves_unsupported_task_gap(tail):
    head = f"{OWNER}의 정비 예정일은 {DATE}이며"
    source = f"{head}, {tail}"
    result, trace, _ = analyze(source, EMPTY)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert claim.object.value == "2044-02-29"
    assert [source[span.start : span.end] for span in claim.source_spans] == [head]
    assert surfaces(result) == [OWNER, DATE, "모래빛 팀"]
    assert result.issues == (AnalysisIssueCode.INCOMPLETE,)
    (gap,) = trace.rejections
    assert gap.reason == "claim_not_verified"
    assert source[gap.source_span.start : gap.source_span.end] == tail


def test_maintenance_due_date_does_not_override_conflicting_model_owner_type():
    source = f"{OWNER}의 정비 예정일은 {DATE}이다."
    output = {**EMPTY, "entities": [entity(OWNER, "organization")]}
    result, _, _ = analyze(source, output)

    assert not result.statements
    assert AnalysisIssueCode.INCOMPLETE in result.issues


@pytest.mark.parametrize(
    ("failure", "error", "issue"),
    [
        ("schema", "llm_invalid_schema", AnalysisIssueCode.INVALID_DATA),
        ("length", "llm_generation_incomplete", AnalysisIssueCode.INCOMPLETE),
    ],
)
def test_maintenance_due_date_recovery_keeps_model_failure_visible(failure, error, issue):
    source = f"{OWNER}의 정비 예정일은 {DATE}이다."

    def respond(_decoded, request):
        if failure == "schema":
            return {**EMPTY, "unexpected": "SYNTHETIC-INVALID-FIELD"}
        payload = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "done": True,
                "done_reason": "length",
                "prompt_eval_count": 123,
                "eval_count": 512,
                "message": {"role": "assistant", "content": ""},
            },
        )

    result, trace, requests = analyze(source, respond)

    (claim,) = result.statements
    assert claim.predicate == "scheduled_for"
    assert claim.object.value == "2044-02-29"
    assert [source[span.start : span.end] for span in claim.source_spans] == [source]
    assert result.status is AnalysisStatus.PARTIAL
    assert result.issues == (issue,)
    assert trace.chunks[0].error == error
    assert trace.chunks[0].metadata.input_tokens == 123
    assert trace.chunks[0].metadata.output_tokens == (512 if failure == "length" else 97)
    assert trace.chunks[0].raw is None
    assert error in {rejection.reason for rejection in trace.rejections}
    assert trace.llm_calls == len(requests) == 1
