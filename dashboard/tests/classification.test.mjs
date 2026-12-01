import assert from 'node:assert/strict';
import test from 'node:test';
import { classificationsFor, evidenceExcerpt } from '../src/classification.ts';

const record = {
  analysis_id: 'masked-analysis',
  result: { input: { input_id: 'masked-input', text: '📄가🙂나입니다' } },
};

test('an older analysis has no assigned classification, and policy versions stay separate', () => {
  assert.deepEqual(classificationsFor(record), []);
  const first = {
    input_id: 'masked-input',
    analysis_id: 'masked-analysis',
    recommended_grade: null,
    review_required: true,
    policy_version: '1',
  };
  const second = { ...first, recommended_grade: 'S', policy_version: '2' };
  const results = [first, { ...first, input_id: 'original-input' }, second,
    { ...second, analysis_id: 'original-analysis' }];
  assert.deepEqual(classificationsFor({ ...record, classifications: results }), [first, second]);
});

test('Python code-point offsets select the exact evidence for the active input', () => {
  const input = record.result.input;
  const points = Array.from(input.text);
  const span = { input_id: input.input_id, start: 1, end: 4 };
  assert.equal(evidenceExcerpt(points, input.input_id, span), '가🙂나');
  for (const invalid of [
    { ...span, input_id: 'original-input' },
    { ...span, start: -1 },
    { ...span, end: points.length + 1 },
    { ...span, start: 4 },
    { ...span, start: 1.5 },
  ]) {
    assert.equal(evidenceExcerpt(points, input.input_id, invalid), null);
  }
});
