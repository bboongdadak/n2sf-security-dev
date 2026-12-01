import asyncio
from datetime import timedelta

from test_hybrid_inference import FixtureClient, _retransmit, _setup
from test_knowledge_graph import Fact, literal
from test_rule_inference import SCOPE, literal_join_registry, schedule_pair, typed_input

from security_engine.engines.aggregation.risk.models import recipient_join_key
from security_engine.engines.aggregation.risk.proofs import iter_proofs


def test_risk_proof_replays_exact_literal_join_once_per_transmission():
    label = literal("night garden code")
    old = typed_input((("온실부서", "department"),), Fact(0, "support_key", label))
    repeat = _retransmit(old)
    current = typed_input((("등불부서", "department"),), Fact(0, "active_key", label))
    _, _, hybrid = _setup(
        (old, repeat), current, FixtureClient(lambda _: []), registry=literal_join_registry()
    )
    result = asyncio.run(hybrid.evaluate(SCOPE, current=current))
    context = hybrid._verified_risk_context(result, authority=None, current=current, validity=())
    assert context is not None

    issues = []
    proofs = tuple(
        iter_proofs(
            context,
            result,
            authority=None,
            validity=(),
            assessed_at=current.observed_at,
            observed_since=current.observed_at - timedelta(days=1),
            charge=lambda _: None,
            issue=lambda *issue: issues.append(issue),
        )
    )
    assert not issues
    assert len(proofs) == 2
    assert {proof.view for proof in proofs} == {"U"}
    assert len({proof.output.content_digest for proof in proofs}) == 1
    assert len({proof.output.proof_digest for proof in proofs}) == 2
    assert {
        next(
            claim.source.operation_id
            for claim in proof.claims
            if claim.source.kind.value == "confirmed"
        )
        for proof in proofs
    } == {old.operation_id, repeat.operation_id}
    for proof in proofs:
        (requirement,) = proof.join_keys
        (key,) = requirement.options
        assert key.means == recipient_join_key(
            "n2sf-rule-literal", label.datatype, label.model_dump_json()
        )
        assert not key.assertions


def test_risk_proof_gate_rejects_same_object_with_tampered_issued_content():
    history, current, authority = schedule_pair()
    _, _, hybrid = _setup((history,), current, FixtureClient(lambda _: []))
    result = asyncio.run(hybrid.evaluate(SCOPE, authority=authority, current=current))
    assert (
        hybrid._verified_risk_context(result, authority=authority, current=current, validity=())
        is not None
    )

    object.__setattr__(result.rules, "confirmed", ())
    assert (
        hybrid._verified_risk_context(result, authority=authority, current=current, validity=())
        is None
    )
