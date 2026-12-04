"""Exercise the opt-in hybrid/risk path through the actual local decision boundary."""
from contextlib import asynccontextmanager
import json

import httpx
import pytest

from security_engine.core.llm import OllamaClient, OllamaSettings
from test_track_b_graph import (
    POL, SCOPE, NOW, TEXT, body, prior, review_graph, async_test, service, submit,
)


def semantic_factory(mode="match"):
    calls = []

    def model(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        incoming = json.loads(request.content)
        document = json.loads(incoming["messages"][-1]["content"])
        calls.append(document)
        if mode == "failure":
            return httpx.Response(503, json={"error": "synthetic outage"})
        if mode == "empty":
            proposals = []
        else:
            cid, candidate = next(iter(document["candidates"].items()))
            ids = candidate["support"]
            claims = [document["claims"][key] for key in ids]
            role = next(claim for claim in claims if claim["predicate"] == "operates")
            fact = next(claim for claim in claims if claim["predicate"] == "scheduled_for")
            proposals = [{"kind": "conclusion", "predicate": "operating_schedule",
                          "arguments": [role["subject"], role["object"], fact["object"]],
                          "evidence": ids, "candidate": cid}]
            if mode == "invalid":
                proposals[0]["arguments"][0] = "e999"
        return httpx.Response(200, json={"model": incoming["model"], "done": True,
            "done_reason": "stop", "prompt_eval_count": 300, "eval_count": 30,
            "message": {"role": "assistant", "content": json.dumps({"proposals": proposals})}})

    @asynccontextmanager
    async def factory():
        async with OllamaClient(OllamaSettings(), transport=httpx.MockTransport(model)) as client:
            yield client
    return factory, calls


@pytest.mark.parametrize("first,second", [("graph-operator", "graph-schedule"),
                                            ("graph-schedule", "graph-operator")])
def test_hybrid_verified_semantic_match(first, second):
    factory, calls = semantic_factory()
    review = review_graph(POL.graph, SCOPE, second, body(second), [prior(first)], NOW,
                          semantic_client_factory=factory)
    assert review.status == "block"
    assert len(calls) == 1
    assert review.hybrid["status"] == "evaluated"
    assert review.hybrid["coverage"] == "complete", review.hybrid
    assert review.hybrid["matches"] == 1, review.hybrid
    assert review.risk["current"] is True, review.risk
    assert review.risk["findings"] >= 1
    assert review.risk["classified_extents"] == 2
    # No independent impact or recipient-visible join attestation is available.
    assert {"impact", "visibility"} <= set(review.risk["required_gaps"])
    assert review.risk["enforcement"] == "diagnostic_only"


@pytest.mark.parametrize("mode", ["empty", "invalid", "failure"])
def test_semantic_cannot_override_rule_block(mode):
    factory, calls = semantic_factory(mode)
    review = review_graph(POL.graph, SCOPE, "graph-schedule", body("graph-schedule"),
                          [prior("graph-operator")], NOW, semantic_client_factory=factory)
    assert review.status == "block" and len(calls) == 1
    if mode == "invalid":
        assert review.hybrid["rejected"] == 1
    if mode == "failure":
        assert "model_unavailable" in review.hybrid["issues"]


def test_hybrid_no_history_no_model_call():
    factory, calls = semantic_factory()
    review = review_graph(POL.graph, SCOPE, "graph-operator", body("graph-operator"), [], NOW,
                          semantic_client_factory=factory)
    assert review.status == "clear" and calls == []
    assert review.risk["status"] == "none_in_scope" and review.risk["current"]


def test_factory_failure_does_not_allow():
    @asynccontextmanager
    async def unavailable():
        raise RuntimeError("test unavailable")
        yield  # pragma: no cover
    review = review_graph(POL.graph, SCOPE, "graph-operator", body("graph-operator"), [], NOW,
                          semantic_client_factory=unavailable)
    assert review.status == "hold" and review.hybrid["status"] == "unavailable"


@async_test
async def test_hybrid_asgi_real_engines_and_audit(service):
    factory, calls = semantic_factory()
    service.semantic_client_factory = factory
    first, a = await submit(service, TEXT["graph-university-operator"])
    second, b = await submit(service, TEXT["graph-university-schedule"])
    assert first["action"] == "ALLOW" and a["demo_message"]["delivery"] == "confirmed"
    assert second["action"] == "BLOCK" and b["demo_message"]["delivery"] == "not_forwarded"
    assert len(calls) == 1 and b["graph_review"]["hybrid"]["matches"] == 1
    assert b["graph_review"]["risk_assessment"]["current"] is True
    assert b["analyses"] == []
    assert b["demo_message"]["request_text"] == TEXT["graph-university-schedule"]
    assert b["demo_message"]["forwarded_text"] is None
    assert len(service.ledger.accepted(service.scopes["publisher"].scope)) == 1
    assert any(row["combination_risk"] for row in service.store.console_rows(None))


@async_test
async def test_hybrid_existing_mask_and_unknown(service):
    factory, calls = semantic_factory()
    service.semantic_client_factory = factory
    first, a = await submit(service, '공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.')
    second, b = await submit(service, '승인되지 않은 문장입니다.')
    assert first["action"] == "MASK" and a["demo_message"]["delivery"] == "confirmed"
    assert second["action"] == "HOLD" and not b["analyses"]
    assert calls == []


@async_test
async def test_hybrid_other_asset_not_combined(service):
    factory, calls = semantic_factory()
    service.semantic_client_factory = factory
    a, _ = await submit(service, TEXT["graph-operator"])
    b, d = await submit(service, TEXT["graph-university-schedule"])
    assert a["action"] == "ALLOW" and b["action"] == "ALLOW", (a, b, d["graph_review"])
    assert calls == [] and d["graph_review"]["matched_history_count"] == 0


@async_test
async def test_hybrid_existing_denied_pair(service):
    factory, calls = semantic_factory()
    service.semantic_client_factory = factory
    a, _ = await submit(service, TEXT["exhibit-map"])
    b, d = await submit(service, TEXT["exhibit-hours"])
    assert a["action"] == "ALLOW" and b["action"] == "BLOCK"
    assert calls == [] and d["demo_message"]["delivery"] == "not_forwarded"


@async_test
async def test_hybrid_transport_failure_with_verified_block(service):
    factory, calls = semantic_factory("failure")
    service.semantic_client_factory = factory
    a, _ = await submit(service, TEXT["graph-university-operator"])
    b, d = await submit(service, TEXT["graph-university-schedule"])
    assert a["action"] == "ALLOW" and b["action"] == "BLOCK"
    assert calls and d["graph_review"]["hybrid"]["coverage"] == "partial"
    assert d["demo_message"]["delivery"] == "not_forwarded"
