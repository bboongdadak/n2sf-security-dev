"""Scope-local operator identity and verified distinct-asset controls."""
from test_track_b_graph import async_test, submit
from test_track_b_general import general_service, extractor, mock_candidates, samples
from test_track_b_hybrid import semantic_factory
import pytest


@pytest.mark.parametrize('actor,first_asset,second_asset', [
    ('가온대학교', '통합인증시스템', '연구자료시스템'),
    ('해솔연구원', '자산관리시스템', '실습예약시스템'),
    ('늘봄부서', '전자문서시스템', '시설관리시스템'),
])
@pytest.mark.parametrize('hybrid', [False, True])
@async_test
async def test_same_operator_different_assets(general_service, actor, first_asset, second_asset, hybrid):
    a = (actor, first_asset, 2036, 7, 9)
    b = (actor, second_asset, 2036, 8, 10)
    first, a_schedule = samples(a)
    second, b_schedule = samples(b)
    second = second.replace('운영한다.', '운영하고 있다.')
    inputs = {first: mock_candidates(first, a, 'operation'),
              second: mock_candidates(second, b, 'operation'),
              a_schedule: mock_candidates(a_schedule, a, 'schedule'),
              b_schedule: mock_candidates(b_schedule, b, 'schedule')}
    general_service.analyze_input = extractor(inputs)
    if hybrid:
        general_service.semantic_client_factory, calls = semantic_factory()
    for text in (first, second):
        d, v = await submit(general_service, text)
        assert d['action'] == 'ALLOW', (d, v['graph_review'])
        assert v['demo_message']['delivery'] == 'confirmed'
        assert v['graph_review']['coverage'] == 'complete'
    for text in (a_schedule, b_schedule):
        d, v = await submit(general_service, text)
        assert d['action'] == 'BLOCK', (d, v['graph_review'])
        assert v['graph_review']['rule_predicates'] == ['operating_schedule']
        assert v['graph_review']['matched_history_count'] == 1
        assert v['demo_message']['forwarded_text'] is None
    if hybrid:
        assert len(calls) == 2


@async_test
async def test_same_asset_conflicting_operator_still_holds(general_service):
    a = ('가온대학교', '통합인증시스템', 2036, 7, 9)
    b = ('해솔연구원', '통합인증시스템', 2036, 7, 9)
    first, _ = samples(a)
    second, _ = samples(b)
    general_service.analyze_input = extractor({first: mock_candidates(first, a, 'operation'),
                                               second: mock_candidates(second, b, 'operation')})
    assert (await submit(general_service, first))[0]['action'] == 'ALLOW'
    assert (await submit(general_service, second))[0]['action'] == 'HOLD'
