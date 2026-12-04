"""Repeated delivery is not a new fact, and does not waive other gates."""
import pytest
from test_track_b_general import general_service, samples, PAIRS
from test_track_b_graph import async_test, submit
from test_track_b_hybrid import semantic_factory

@pytest.mark.parametrize('index,reverse', [(0,False),(1,True),(2,False),(3,True)])
@async_test
async def test_verified_repeat_then_combination(general_service,index,reverse):
    factory,calls = semantic_factory()
    general_service.semantic_client_factory = factory
    first, second = samples(PAIRS[index])
    if reverse:
        first,second = second,first
    for index in range(3):
        decision, view = await submit(general_service,first)
        assert decision['action'] == 'ALLOW', view['graph_review']
        assert view['demo_message']['delivery'] == 'confirmed'
        if index:
            assert view['graph_review']['hybrid']['repeat_verified'] is True
            assert view['graph_review']['hybrid']['issues'] == ['repeated_input']
    assert calls == []
    decision,view = await submit(general_service,second)
    assert decision['action'] == 'BLOCK', view['graph_review']
    assert view['demo_message']['delivery'] == 'not_forwarded'
    assert len(calls) == 1
    assert len(general_service.ledger.accepted(general_service.scopes['publisher'].scope)) == 3


@async_test
async def test_repeated_blocked_body_does_not_gain_approval(general_service):
    general_service.semantic_client_factory, _ = semantic_factory()
    first, second = samples(PAIRS[0])
    assert (await submit(general_service,first))[0]['action'] == 'ALLOW'
    for _ in range(2):
        decision, view = await submit(general_service,second)
        assert decision['action'] == 'BLOCK'
        assert view['demo_message']['delivery'] == 'not_forwarded'
    assert len(general_service.ledger.accepted(general_service.scopes['publisher'].scope)) == 1


@async_test
async def test_repeat_requires_fresh_identity_and_matching_evidence(general_service):
    from dataclasses import replace
    from uuid import uuid4
    from test_track_b_graph import body, NOW, SCOPE
    from test_track_b_general import POL
    from security_engine.synthetic_delivery.graph_review import _verified_repeat
    from security_engine.synthetic_delivery.ledger import PriorDelivery
    text = samples(PAIRS[0])[0]
    async def extract():
        return await general_service.analyze_input(body('graph-operator').input.model_copy(update={'text':text}))
    old, current = await extract(), await extract()
    source_id = 'synthetic-type-operation'
    prior = PriorDelivery(str(uuid4()),source_id,str(old.metadata.analysis_id),old,NOW)
    assert _verified_repeat(POL.graph,SCOPE,source_id,current,[prior])
    assert not _verified_repeat(POL.graph,SCOPE,source_id,old,[prior])
    reused_request = current.model_copy(update={'input':current.input.model_copy(update={'context':current.input.context.model_copy(update={'request_id':old.input.context.request_id})})})
    assert not _verified_repeat(POL.graph,SCOPE,source_id,reused_request,[prior])
    assert not _verified_repeat(POL.graph,SCOPE,source_id,current,[replace(prior,analysis=None)])
    assert not _verified_repeat(POL.graph,SCOPE,source_id,current,[replace(prior,source_id='synthetic-type-schedule')])
    wrong_route = current.model_copy(update={'input':current.input.model_copy(update={'context':current.input.context.model_copy(update={'destination_id':'other'})})})
    assert not _verified_repeat(POL.graph,SCOPE,source_id,wrong_route,[prior])
    wrong_scope = current.model_copy(update={'input':current.input.model_copy(update={'context':current.input.context.model_copy(update={'session_id':'other'})})})
    assert not _verified_repeat(POL.graph,SCOPE,source_id,wrong_scope,[prior])
    changed = current.model_copy(update={'statements':()})
    assert not _verified_repeat(POL.graph,SCOPE,source_id,changed,[prior])
    assert not _verified_repeat(POL.graph.model_copy(update={'synthetic_name_identity':False}),SCOPE,source_id,current,[prior])
