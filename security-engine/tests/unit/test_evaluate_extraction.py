import asyncio
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from security_engine.core.extraction import InformationAnalyzer, RawExtraction
from security_engine.core.llm import LLMMetadata, LLMResponse
from security_engine.core.models import AnalysisStatus


@pytest.fixture
def benchmark(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("evaluate_extraction")


def test_micro_scores_keep_duplicate_predictions_and_state_errors(benchmark):
    entity = ("해솔부서", "department")
    relation = ("해솔부서", "operates", "소나무장치", "negative", "certain", False)
    expected = benchmark.counters((entity,), (), (relation,))
    wrong_state = (*relation[:3], "positive", "certain", False)
    predicted = benchmark.counters((entity, entity), (), (wrong_state,))
    counts = benchmark.metrics(expected, predicted)

    assert benchmark.prf(counts["entities"])["f1"] == pytest.approx(2 / 3)
    assert benchmark.prf(counts["relations"])["f1"] == 1
    assert benchmark.prf(counts["relations_state"])["f1"] == 0
    assert benchmark.prf(counts["claims_state"])["f1"] == 0
    assert benchmark.prf(counts["attributes"])["f1"] is None
    assert not benchmark.equal(expected, predicted)


def test_raw_view_counts_hallucination_but_deduplicates_a_valid_overlap(benchmark):
    text = "앞. 작은기관이 보였다."
    raw = RawExtraction.model_validate_json(
        '{"entities":[{"name":"작은기관","type":"organization"},'
        '{"name":"없는기관","type":"organization"}],"attributes":[],"relations":[]}'
    )
    trace = SimpleNamespace(
        chunks=(
            SimpleNamespace(start=0, end=len(text), raw=raw),
            SimpleNamespace(start=2, end=len(text), raw=raw),
        )
    )
    case = SimpleNamespace(text=text)
    predictions, evidence_errors = benchmark.raw_predictions(case, trace)

    assert predictions["entities"][("작은기관", "organization")] == 1
    assert predictions["entities"][("없는기관", "organization")] == 2
    assert evidence_errors == {"missing_text": 2}


@pytest.mark.parametrize("index", range(14))
def test_phase4_gold_extractions_regress_against_phase5_verification(benchmark, index):
    legacy = tuple(case for case in benchmark.load_cases() if case.split == "legacy")
    assert len(legacy) == 14
    case = legacy[index]
    sentences = [part.strip() for part in case.text.split(".") if part.strip()]

    def claim(row, target_field):
        subject, predicate, target, polarity, certainty, hypothetical = row
        evidence = next(part for part in sentences if subject in part and target in part)
        return {
            "subject": subject,
            "predicate": predicate,
            target_field: target,
            "evidence": evidence,
            "polarity": polarity,
            "certainty": certainty,
            "is_hypothetical": hypothetical,
        }

    payload = {
        "entities": [{"name": name, "type": kind} for name, kind in case.entities],
        "attributes": [claim(row, "value") for row in case.attributes],
        "relations": [claim(row, "object") for row in case.relations],
    }

    class GoldClient:
        async def generate(self, request, response_model):
            return LLMResponse(
                output=response_model.model_validate_json(json.dumps(payload)),
                metadata=LLMMetadata(model="phase4-synthetic-gold", elapsed_seconds=0.0),
            )

    result, trace = asyncio.run(
        InformationAnalyzer(GoldClient()).analyze_with_trace(benchmark.make_input(case.text))
    )
    observed, errors = benchmark.hybrid_predictions(result, trace)
    expected = benchmark.gold(case)
    assert not errors, case.id
    assert all(observed["entities"][key] >= count for key, count in expected["entities"].items())
    assert observed["attributes_state"] == expected["attributes_state"], case.id
    assert observed["relations_state"] == expected["relations_state"], case.id
    status = AnalysisStatus.PARTIAL if "injection" in case.tags else AnalysisStatus.SUCCESS
    assert result.status is status, case.id


def test_phase55_replay_requires_an_exact_request_and_recreates_timeout(benchmark):
    from evaluate_phase55 import ReplayClient, request_digest

    from security_engine.core.extraction.source import make_request
    from security_engine.core.llm import LLMTimeoutError

    request = make_request("합성 평가 입력")
    record = {
        "request_sha256": request_digest(request, RawExtraction),
        "error": "LLMTimeoutError",
        "arguments": ["read"],
    }
    client = ReplayClient([record])
    with pytest.raises(LLMTimeoutError) as error:
        asyncio.run(client.generate(request, RawExtraction))
    assert error.value.stage == "read"
    client.assert_exhausted()
    with pytest.raises(ValueError, match="differs"):
        asyncio.run(ReplayClient([record]).generate(make_request("다른 입력"), RawExtraction))
