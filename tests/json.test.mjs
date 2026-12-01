import assert from 'node:assert/strict';
import test from 'node:test';
import { parseJsonDocument } from '../src/json.ts';

test('unsafe positive and negative integer literals remain exact in the analysis UI', () => {
  const raw = '{"statements":[{"object":{"kind":"literal","datatype":"integer","value":9007199254740993}},{"object":{"kind":"literal","datatype":"integer","value":-9007199254740993}}]}';
  const { data } = parseJsonDocument(raw);
  assert.equal(data.statements[0].object.value, 9007199254740993n);
  assert.equal(data.statements[1].object.value, -9007199254740993n);
  assert.equal(String(data.statements[0].object.value), '9007199254740993');
  assert.equal(String(data.statements[1].object.value), '-9007199254740993');
});

test('all 4300 supported integer digits survive nested arrays and both signs', () => {
  const digits = '9'.repeat(4300);
  const raw = `{"analyses":[{"result":{"values":[${digits},-${digits}]}}]}`;
  const { data } = parseJsonDocument(raw);
  assert.equal(String(data.analyses[0].result.values[0]), digits);
  assert.equal(String(data.analyses[0].result.values[1]), `-${digits}`);
});

test('safe integers, counters, decimal numbers, booleans and null retain their types', () => {
  const { data } = parseJsonDocument('[0,-0,42,9007199254740991,-9007199254740991,9007199254740992,-9007199254740992,1.25,-0.125,1e2,true,null]');
  assert.deepEqual(data, [0, -0, 42, Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER, 9007199254740992n, -9007199254740992n, 1.25, -0.125, 100, true, null]);
});

test('numeric strings and JSON-like content inside strings are never rewritten', () => {
  const expected = {
    integer: '9007199254740993',
    negative: '-9007199254740993',
    decimal: '1.234567890123456789',
    embedded: '{"value":9007199254740993}',
    escaped: '"9007199254740993" \\ 한글',
  };
  assert.deepEqual(parseJsonDocument(JSON.stringify(expected)).data, expected);
});

test('JSON view and download source preserve response text including number tokens', async () => {
  const raw = ' \n{ "large": 9007199254740993, "float": 1.2500e+2, "escaped": "\\uD55C\\uAE00", "small": -0 }\r\n';
  const document = parseJsonDocument(await new Response(raw).text());
  assert.equal(document.raw, raw);
  assert.equal(await new Blob([document.raw], { type: 'application/json' }).text(), raw);
});

test('invalid JSON cannot become an apparently valid audit record', () => {
  assert.throws(() => parseJsonDocument('{"value":9007199254740993,}'), SyntaxError);
  assert.throws(() => parseJsonDocument('{"value":01}'), SyntaxError);
});
