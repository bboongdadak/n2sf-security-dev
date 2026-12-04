"""Generation constraints and proof-preserving candidate normalization."""
import pytest
from security_engine.core.extraction.raw import RawExtractionEnvelope
from security_engine.core.extraction.vocabulary import EntityType, Predicate, RELATIONS
from security_engine.engines.classification import classify
from test_track_b_graph import async_test, body
from test_track_b_general import CLASS, extractor, mock_candidates

ROW = ('은빛연구원', '기록연계시스템', 2040, 2, 29)
DATE = '기록연계시스템의 정기 점검 예정일은 2040년 2월 29일이다.'
OP = '기록연계시스템은 은빛연구원이 운영한다.'


def test_generation_schema_distinguishes_argument_kinds():
    definitions = RawExtractionEnvelope.model_json_schema()['$defs']
    assert set(definitions['RawEntity']['properties']['type']['enum']) == set(EntityType)
    assert set(definitions['RawRelation']['properties']['predicate']['enum']) == RELATIONS
    assert set(definitions['RawAttribute']['properties']['predicate']['enum']) == set(Predicate) - RELATIONS


@pytest.mark.parametrize('value,valid', [('2040-02-29', True), ('2040.2.29', True), ('2040-03-01', False)])
@pytest.mark.parametrize('kind', ['attribute', 'relation'])
@async_test
async def test_equivalent_normalized_date(value, valid, kind):
    data = mock_candidates(DATE, ROW, 'schedule')
    data['attributes'][0]['value'] = value
    if kind == 'relation':
        raw = data['attributes'].pop()
        raw['object'] = raw.pop('value')
        data['relations'].append(raw)
    source = body('graph-schedule').input.model_copy(update={'text': DATE})
    result = await extractor({DATE:data})(source)
    assert (result.status == 'success') is valid, result
    assert (classify(result, CLASS).recommended_grade == 'O') is valid


@pytest.mark.parametrize('mutation,valid', [('none', True), ('wrong_quote', False), ('wrong_state', False), ('wrong_predicate', False), ('wrong_offset', False)])
@async_test
async def test_direction_repair_requires_source_proof(mutation, valid):
    data = mock_candidates(OP, ROW, 'operation')
    rel = data['relations'][0]
    rel['subject'], rel['object'] = rel['object'], rel['subject']
    if mutation == 'wrong_quote':
        rel['evidence'] = OP.replace('운영한다', '사용한다')
    elif mutation == 'wrong_state':
        rel['polarity'] = 'negative'
    elif mutation == 'wrong_predicate':
        rel['predicate'] = 'uses'
    elif mutation == 'wrong_offset':
        rel['start'] = 1
    source = body('graph-schedule').input.model_copy(update={'text': OP})
    result = await extractor({OP:data})(source)
    assert (result.status == 'success') is valid, result
    assert (classify(result, CLASS).recommended_grade == 'O') is valid


def test_report_distinguishes_missing_prerequisite_receipt():
    from evaluate_track_b_live import summarize
    rows = [
        dict(case='a', turn=1, category='reverse', expected='ALLOW', actual='HOLD', received=False, **{'pass':False}),
        dict(case='a', turn=2, category='reverse', expected='BLOCK', actual='ALLOW', received=True, **{'pass':False}),
        dict(case='b', turn=1, category='compound', expected='BLOCK', actual='ALLOW', received=True, **{'pass':False}),
        dict(case='c', turn=1, category='control', expected='ALLOW', actual='ALLOW', received=True, **{'pass':True}),
    ]
    summary = summarize(rows)
    assert summary['unexpected_receipts'] == 2
    assert summary['unexpected_receipts_after_missing_expected_receipt'] == 1
    assert summary['other_unexpected_receipts'] == 1
    assert summary['scenarios_passed'] == 1
