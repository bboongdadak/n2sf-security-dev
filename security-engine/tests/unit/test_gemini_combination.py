import asyncio
import importlib
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from schemas.decisions import BoundAnalysis, DecisionRequest, RequestContext
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
)
from security_engine.engines.classification import ClassificationPolicy, PublicApproval, classify

PUBLIC = "합성 🔵 ABAB 공개문"
POLICY = ClassificationPolicy(
    policy_id="synthetic-test",
    version="1",
    organization_id="synthetic",
    public_approvals=(PublicApproval(rule_id="test-public", text=PUBLIC),),
)


@pytest.fixture
def combination(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("gemini_combination")


def snapshot(request, prompt, destination_id=None):
    context = InputContext(
        request_id=UUID(request.request_id),
        direction=InputDirection.INPUT,
        destination_id=destination_id or request.destination.removeprefix("https://"),
        principal_id="test-user",
        session_id="test-session",
        organization_id="synthetic",
    )
    source = AnalysisResult(
        input=InputData(input_id=uuid4(), context=context, text=prompt),
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic"),
        status=AnalysisStatus.SUCCESS,
    )
    return source, classify(source, POLICY)


def run(
    combination,
    *,
    first=None,
    second=None,
    wire_overrides=None,
    modify_recheck=None,
    analysis_destination=None,
    legacy_gemini_only=False,
):
    request = DecisionRequest(
        **{
            "request_id": str(uuid4()),
            "destination": "https://gemini.google.com",
            "conversation_id": "test-conversation",
            "prompt": PUBLIC,
            **(wire_overrides or {}),
        }
    )
    source, grade = snapshot(request, request.prompt, analysis_destination)

    async def provider(wire, version, body, _advice):
        assert wire == request
        authority = dict(
            request_id=wire.request_id,
            principal_id="test-user",
            session_id="test-session",
            conversation_id=wire.conversation_id,
            permissions=frozenset({"external_llm.send"}),
        )
        aggregate = dict(
            schema_version="0.1",
            request_id=wire.request_id,
            analysis_id=str(body.metadata.analysis_id),
            principal_id="test-user",
            session_id="test-session",
            direction="input",
            destination_id=wire.destination.removeprefix("https://"),
            analysis_status="success",
            classification={"original_grade": "O", "effective_grade": "O"},
            combination_risk={"detected": False},
        )
        binding = dict(body_version=version, prompt=body.input.text, mask_targets=())
        settings = (first if version == 1 else second) or {}
        authority.update(settings.get("authority", {}))
        aggregate.update(settings.get("result", {}))
        binding.update(settings.get("binding", {}))
        return RequestContext(**authority), BoundAnalysis(result=aggregate, **binding)

    async def reanalyze(masked):
        fresh, advice = snapshot(request, masked)
        if modify_recheck == "reused_input_id":
            fresh = fresh.model_copy(
                update={"input": fresh.input.model_copy(update={"input_id": source.input.input_id})}
            )
        elif modify_recheck == "reused_analysis_id":
            fresh = fresh.model_copy(update={"metadata": source.metadata})
        elif modify_recheck == "wrong_body":
            return snapshot(request, PUBLIC)
        elif modify_recheck == "wrong_destination":
            return snapshot(request, masked, "claude.ai")
        elif modify_recheck == "wrong_request":
            ctx = fresh.input.context.model_copy(update={"request_id": uuid4()})
            fresh = fresh.model_copy(
                update={"input": fresh.input.model_copy(update={"context": ctx})}
            )
        return fresh, advice

    return asyncio.run(
        combination.CombinationReviewer(provider, legacy_gemini_only=legacy_gemini_only).evaluate(
            request, source, grade, reanalyze
        )
    )


REQUIRES_MASK = dict(
    result={
        "classification": {"original_grade": "O", "effective_grade": "S"},
        "combination_risk": {"detected": True},
    },
    binding={"mask_targets": ("ABA", "BAB")},
)


def test_complete_review_and_independent_approved_replacement(combination):
    result = run(combination)
    assert result.decision.action == "ALLOW"
    assert result.effective_grade == "O"
    result = run(combination, first=REQUIRES_MASK)
    assert result.decision.action == "MASK"
    assert result.decision.masked_prompt == "합성 🔵 [마스킹됨] 공개문"
    assert result.mask_spans == ((PUBLIC.index("ABAB"), PUBLIC.index("ABAB") + 4),)
    assert result.replacement_classification.recommended_grade is None
    assert result.replacement_effective_grade == "O"
    assert len(set(result.risk_analysis_ids)) == 2


@pytest.mark.parametrize(
    ("change", "action"),
    [
        ({"binding": {"prompt": "다른 합성 본문"}}, "HOLD"),
        ({"binding": {"body_version": 2}}, "HOLD"),
        ({"authority": {"conversation_id": "other"}}, "HOLD"),
        ({"authority": {"request_id": "other"}}, "HOLD"),
        ({"authority": {"principal_id": "other"}}, "HOLD"),
        ({"result": {"direction": "output"}}, "HOLD"),
        ({"result": {"request_id": "other"}}, "HOLD"),
        ({"result": {"analysis_id": "another-analysis"}}, "HOLD"),
        ({"result": {"destination_id": "claude.ai"}}, "HOLD"),
        ({"result": {"session_id": "other"}}, "HOLD"),
        ({"result": {"analysis_status": "partial"}}, "HOLD"),
        ({"result": {"combination_risk": None}}, "HOLD"),
        ({"result": {"combination_risk": {"detected": True}}}, "HOLD"),
        ({"authority": {"permissions": None}}, "HOLD"),
        ({"authority": {"permissions": frozenset()}}, "BLOCK"),
        (
            {"binding": {"confirmed_original_grade": "C"}, "authority": {"permissions": None}},
            "BLOCK",
        ),
        (
            {
                "result": {
                    "classification": {"original_grade": "O", "effective_grade": "C"},
                    "combination_risk": {"detected": True},
                }
            },
            "BLOCK",
        ),
    ],
)
def test_original_scope_risk_and_permissions(combination, change, action):
    outcome = run(combination, first=change)
    assert outcome.decision.action == action
    assert outcome.decision.masked_prompt is None


def test_unresolved_conversation_or_destination_holds(combination):
    assert run(combination, wire_overrides={"conversation_id": "   "}).decision.action == "HOLD"
    assert (
        run(combination, wire_overrides={"destination": "https://other.example"}).decision.action
        == "HOLD"
    )


@pytest.mark.parametrize("host", ["chatgpt.com", "claude.ai"])
def test_evidence_and_legacy_configuration_stay_with_the_intended_host(combination, host):
    request = {"destination": "https://" + host}
    foreign = {"result": {"destination_id": "gemini.google.com"}}
    assert run(combination, wire_overrides=request).decision.action == "ALLOW"
    assert (
        run(combination, wire_overrides=request, legacy_gemini_only=True).decision.action == "HOLD"
    )
    assert (
        run(
            combination, wire_overrides=request, analysis_destination="gemini.google.com"
        ).decision.action
        == "HOLD"
    )
    assert run(combination, wire_overrides=request, first=foreign).decision.action == "HOLD"
    assert (
        run(
            combination, wire_overrides=request, first=REQUIRES_MASK, second=foreign
        ).decision.action
        == "HOLD"
    )


def test_generic_combination_provider_setting_takes_precedence_over_gemini_fallback(
    combination, monkeypatch
):
    async def load():
        async with combination.local_combination_reviewer() as reviewer:
            return reviewer

    async def issue(request, version, source, grade):
        return None

    monkeypatch.setattr(combination, "test_issuer", issue, raising=False)
    entry = "gemini_combination:test_issuer"
    monkeypatch.delenv("N2SF_BROWSER_COMBINATION_PROVIDER", raising=False)
    monkeypatch.setenv("N2SF_GEMINI_COMBINATION_PROVIDER", entry)
    assert asyncio.run(load()).legacy_gemini_only
    monkeypatch.setenv("N2SF_BROWSER_COMBINATION_PROVIDER", entry)
    assert not asyncio.run(load()).legacy_gemini_only
    monkeypatch.setenv("N2SF_BROWSER_COMBINATION_PROVIDER", "")
    assert asyncio.run(load()) is None


@pytest.mark.parametrize(
    "variant",
    ["reused_input_id", "reused_analysis_id", "wrong_body", "wrong_request", "wrong_destination"],
)
def test_recheck_must_bind_new_ids_and_same_request_before_its_evidence_is_retained(
    combination, variant
):
    outcome = run(combination, first=REQUIRES_MASK, modify_recheck=variant)
    assert outcome.decision.action == "HOLD"
    assert outcome.replacement_analysis is None
    assert outcome.mask_spans == ()


@pytest.mark.parametrize(
    ("change", "action"),
    [
        ({"result": {"combination_risk": None}}, "HOLD"),
        ({"binding": {"prompt": PUBLIC}}, "HOLD"),
        ({"result": {"combination_risk": {"detected": True}}}, "HOLD"),
        ({"authority": {"session_id": "other"}}, "HOLD"),
        (
            {
                "result": {
                    "classification": {"original_grade": "O", "effective_grade": "C"},
                    "combination_risk": {"detected": True},
                }
            },
            "BLOCK",
        ),
        ({"binding": {"confirmed_original_grade": "S"}}, "BLOCK"),
    ],
)
def test_upgraded_body_is_released_only_on_fresh_safe_review(combination, change, action):
    outcome = run(combination, first=REQUIRES_MASK, second=change)
    assert outcome.decision.action == action
    assert outcome.decision.masked_prompt is None
    assert outcome.replacement_analysis is not None
