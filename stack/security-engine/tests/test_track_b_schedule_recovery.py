"""Replay a live malformed schedule candidate; do not waive unrelated errors."""
import pytest
from test_track_b_general import CLASS, PAIRS, extractor, general_service, mock_candidates, samples
from test_track_b_graph import async_test, body, submit
from security_engine.engines.classification import classify


def malformed(text, row):
    data = mock_candidates(text, row, 'schedule')
    candidate = data['attributes'].pop()
    candidate.pop('value')
    candidate['object'] = row[1]
    data['relations'].append(candidate)
    return data


@pytest.mark.parametrize('row', [
    ('새벽연구원', '시설정보시스템', 2026, 12, 8),
    *PAIRS,
])
@async_test
async def test_self_reference_recovered(row):
    _, text = samples(row)
    source = body('graph-schedule').input.model_copy(update={'text': text})
    result = await extractor({text: malformed(text, row)})(source)
    assert result.status == 'success', result
    assert result.metadata.analyzer_version == '1.7.8'
    assert len(result.statements) == 1
    assert classify(result, CLASS).recommended_grade == 'O'


@pytest.mark.parametrize('mutation', [
    'wrong_date', 'wrong_quote', 'wrong_offset', 'wrong_state', 'missing_subject',
    'wrong_predicate', 'wrong_object', 'truncated_quote', 'extra_bad_claim', 'invalid_date',
])
@async_test
async def test_bad_candidate_still_held(mutation):
    row = PAIRS[0]
    _, text = samples(row)
    if mutation == 'invalid_date':
        text = text.replace('3월 12일', '2월 30일')
    data = malformed(text, row)
    rel = data['relations'][0]
    if mutation == 'wrong_date':
        rel['object'] = '2031년 3월 13일'
    elif mutation == 'wrong_quote':
        rel['evidence'] = text.replace('12일', '13일')
    elif mutation == 'wrong_offset':
        rel['start'] = 1
    elif mutation == 'wrong_state':
        rel['polarity'] = 'negative'
    elif mutation == 'missing_subject':
        data['entities'] = []
    elif mutation == 'wrong_predicate':
        rel['predicate'] = 'operates'
        rel['object'] = '다른시스템'
    elif mutation == 'wrong_object':
        rel['object'] = '다른시스템'
    elif mutation == 'truncated_quote':
        rel['evidence'] = text.split(' 일정')[0]
    elif mutation == 'extra_bad_claim':
        data['relations'].append({**rel, 'object': '2031년 3월 13일'})
    source = body('graph-schedule').input.model_copy(update={'text': text})
    result = await extractor({text: data})(source)
    assert result.status != 'success', result
    assert classify(result, CLASS).recommended_grade is None


@async_test
async def test_different_asset_then_matching_asset(general_service):
    actor = ('별빛연구원', '연구지원시스템', 2026, 12, 10)
    other = ('새벽연구원', '시설정보시스템', 2026, 12, 8)
    operation, matching = samples(actor)
    _, different = samples(other)
    general_service.analyze_input = extractor({
        operation: mock_candidates(operation, actor, 'operation'),
        different: malformed(different, other),
        matching: malformed(matching, actor),
    })
    assert (await submit(general_service, operation))[0]['action'] == 'ALLOW'
    assert (await submit(general_service, different))[0]['action'] == 'ALLOW'
    decision, detail = await submit(general_service, matching)
    assert decision['action'] == 'BLOCK'
    assert detail['graph_review']['matched_history_count'] == 1
