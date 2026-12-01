import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createDecisionListener } from '../src/decision-client.mjs';
import { DEFAULT_DECISION_PORT, readDecisionServer, saveDecisionPort } from '../src/gemini-server.mjs';

const extensionId = 'a'.repeat(32);
const origin = 'https://gemini.google.com';
const sender = {id:extensionId, frameId:0, tab:{id:5}, url:origin + '/app/example', origin};
const message = {
  type:'inspect-prompt', requestId:'0fc124d7-5dfb-499e-9472-50cf0a04688f', prompt:'공유 코드 DEMO-1234',
};
const json = data => Response.json(data);
function run(listener, input = message, from = sender) {
  return new Promise(resolve => {
    if (!listener(input, from, resolve)) resolve(undefined);
  });
}
function listener(fetchDecision, isProtected = async () => true) {
  return createDecisionListener({extensionId, isProtected, fetchDecision});
}

test('one fetch per decision sends only the request, real origin and prompt to loopback', async () => {
  const approved = {action:'MASK', reason_code:'replacement_approved', masked_prompt:'공유 코드 [마스킹됨]'};
  const actual = await run(listener(async (url, options) => {
    assert.equal(url, 'http://127.0.0.1:18001/decisions');
    assert.equal(options.method, 'POST');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.referrerPolicy, 'no-referrer');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
    assert.deepEqual(JSON.parse(options.body), {
      request_id:message.requestId, destination:origin, prompt:message.prompt,
    });
    return json(approved);
  }, async host => host === 'gemini.google.com'), {...message, destination:'http://ignored.invalid'});
  assert.deepEqual(actual, {requestId:message.requestId, action:'MASK',
    reason_code:'replacement_approved', replacement:approved.masked_prompt});
});

test('no fetch for other extensions, frames, origins, oversized prompts, or inactive protection', async () => {
  let calls = 0;
  const fetchDecision = async () => { calls++; return json({action:'ALLOW', reason_code:'ok'}); };
  const check = listener(fetchDecision);
  for (const change of [{frameId:1}, {id:'other'}, {tab:{id:5, incognito:true}}, {tab:null},
    {origin:'https://evil.test'}, {url:'https://gemini.google.com.evil.test'},
    {url:origin + ':444/app'}, {url:'http://gemini.google.com/'}]) {
    assert.equal(await run(check, message, {...sender, ...change}), undefined);
  }
  for (const change of [{requestId:'other'}, {requestId:message.requestId + '\n'}, {prompt:' '},
    {prompt:'a'.repeat(8193)}]) {
    assert.equal((await run(check, {...message, ...change})).action, 'HOLD');
  }
  assert.equal((await run(listener(fetchDecision, async () => false))).action, 'HOLD');
  const settingsUnavailable = listener(fetchDecision, async () => { throw new Error('settings unavailable'); });
  assert.equal((await run(settingsUnavailable)).reason_code, 'decision_unavailable');
  assert.equal(calls, 0);
});

test('only matched paths for the originating provider supply a conversation lookup hint', async () => {
  const conversation = '9efbb8d0181a05cb';
  const uuid = 'b1c87d17-61dd-48f7-bbc7-4ba031b02587';
  for (const [url, expected] of [
    [origin + '/app/' + conversation + '?private=do-not-copy#note', conversation],
    [origin + '/app?conversation=' + conversation, undefined],
    [origin + '/app/' + conversation + '/extra', undefined],
    [origin + '/app/%20' + conversation, undefined],
    ['https://claude.ai/app/' + conversation, undefined],
    ['https://claude.ai/chat/' + uuid, uuid],
    ['https://chatgpt.com/c/' + uuid + '?private=do-not-copy', uuid],
    ['https://chatgpt.com/chat/' + uuid, undefined],
    ['https://claude.ai/c/' + uuid, undefined],
    ['https://chatgpt.com/c/example?conversation=' + uuid, undefined],
  ]) {
    let body;
    const check = listener(async (_url, options) => {
      body = JSON.parse(options.body);
      return json({ action: 'HOLD', reason_code: 'test' });
    });
    await run(check, { ...message, conversationId: 'from-page' }, { ...sender, origin: new URL(url).origin, url });
    assert.equal(body.conversation_id, expected);
    assert.deepEqual(Object.keys(body).sort(), (expected ? ['conversation_id', 'destination', 'prompt', 'request_id']
      : ['destination', 'prompt', 'request_id']));
  }
});

test('accepts each non-mask outcome, plain or with a matching echoed ID', async () => {
  for (const action of ['ALLOW','BLOCK','HOLD']) {
    const result = await run(listener(async () => json({action, reason_code:'valid_reason',
      request_id:message.requestId})));
    assert.deepEqual(result, {requestId:message.requestId, action, reason_code:'valid_reason'});
  }
});

test('overlapping gestures keep their verdicts when the service replies out of order', async () => {
  const second = {...message, requestId:'8cbe1a7b-1efe-4f54-b0e9-88fbd1d7f75b', prompt:'두 번째'};
  const deliveries = new Map();
  let bothStarted;
  const started = new Promise(resolve => { bothStarted = resolve; });
  const check = listener((_url, options) => new Promise(resolve => {
    deliveries.set(JSON.parse(options.body).request_id, resolve);
    if (deliveries.size === 2) bothStarted();
  }));
  const firstVerdict = run(check);
  const secondVerdict = run(check, second);
  await started;
  deliveries.get(second.requestId)(json({action:'BLOCK', reason_code:'destination_denied'}));
  assert.deepEqual(await secondVerdict, {requestId:second.requestId, action:'BLOCK', reason_code:'destination_denied'});
  deliveries.get(message.requestId)(json({action:'ALLOW', reason_code:'public'}));
  assert.deepEqual(await firstVerdict, {requestId:message.requestId, action:'ALLOW', reason_code:'public'});
});

test('unusable, mismatched or contradictory responses all hold the submitted draft', async () => {
  const allow = {action:'ALLOW', reason_code:'valid_reason'};
  for (const data of [null, [], {...allow, extra:1}, {action:'ALLOW'}, {...allow, reason_code:'text\n'},
    {...allow, request_id:'different'}, {...allow, action:'unknown'}, {...allow, masked_prompt:'abc'},
    {action:'MASK', reason_code:'mask'}, {action:'MASK', reason_code:'mask', masked_prompt:' '},
    {action:'MASK', reason_code:'mask', masked_prompt:message.prompt},
    {action:'MASK', reason_code:'mask', masked_prompt:'wrapped ' + message.prompt}]) {
    assert.equal((await run(listener(async () => json(data)))).reason_code, 'invalid_decision');
  }
  for (const response of [new Response('<html>'), new Response('{', {headers:{'content-type':'application/json'}}),
    new Response(' '.repeat(64 * 1024) + JSON.stringify(allow), {headers:{'content-type':'application/json'}})]) {
    assert.equal((await run(listener(async () => response))).reason_code, 'invalid_decision');
  }
  assert.equal((await run(listener(async () => new Response(null, {status:503})))).reason_code,
    'decision_unavailable');
  assert.equal((await run(listener(async () => { throw new TypeError('offline'); }))).reason_code,
    'decision_unavailable');
});

test('a stalled response is cancelled by the deadline with no retry', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let calls = 0;
  let started;
  const fetchStarted = new Promise(resolve => { started = resolve; });
  const check = listener((_url, {signal}) => new Promise((_resolve, reject) => {
    calls++;
    signal.addEventListener('abort', () => reject(signal.reason), {once:true});
    started();
  }));
  const pending = run(check);
  await fetchStarted;
  t.mock.timers.tick(25001);
  assert.deepEqual(await pending, {requestId:message.requestId, action:'HOLD', reason_code:'decision_timeout'});
  assert.equal(calls, 1);
});

test('a late settings read cannot start a fetch after the gesture times out', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let release;
  const settings = new Promise(resolve => { release = resolve; });
  let calls = 0;
  const check = listener(async () => {
    calls++;
    return json({action:'ALLOW', reason_code:'public'});
  }, () => settings);
  const pending = run(check);
  t.mock.timers.tick(25001);
  assert.equal((await pending).reason_code, 'decision_timeout');
  release(true);
  await Promise.resolve();
  assert.equal(calls, 0);
});

test('worker and tab share a capped deadline including time spent delivering the request', async t => {
  t.mock.timers.enable({apis:['setTimeout','Date'], now:100_000});
  for (const [expiresAt, budget] of [[Date.now() - 1, 0], [Date.now() + 100, 100], [Number.MAX_SAFE_INTEGER, 25_000]]) {
    let signal;
    let calls = 0;
    const check = listener((_url, options) => {
      signal = options.signal;
      calls++;
      return new Promise(() => {});
    });
    const pending = run(check, {...message, expiresAt});
    await new Promise(resolve => setImmediate(resolve));
    if (budget) {
      t.mock.timers.tick(budget - 1);
      assert.equal(signal.aborted, false);
      t.mock.timers.tick(1);
      assert.equal(signal.aborted, true);
    }
    assert.equal((await pending).reason_code, 'decision_timeout');
    assert.equal(calls, budget ? 1 : 0);
  }
});

test('all supported services use one configured loopback port and their own verified origin', async () => {
  const calls = [];
  let settingsReads = 0;
  const check = createDecisionListener({
    extensionId, isProtected:async () => true,
    getDecisionServer:async () => {
      settingsReads++;
      return {port:21981, revision:'saved'};
    },
    fetchDecision:async (url, options) => {
      calls.push({url, body:JSON.parse(options.body)});
      return json({action:'HOLD', reason_code:'policy_review'});
    },
  });
  for (const host of ['gemini.google.com', 'chatgpt.com', 'claude.ai']) {
    const page = 'https://' + host;
    const result = await run(check, {...message, endpoint:'https://ignored.invalid', port:3000},
      {...sender, origin:page, url:page + '/app'});
    assert.equal(result.reason_code, 'policy_review');
    const {url, body} = calls.at(-1);
    assert.equal(url, 'http://127.0.0.1:21981/decisions');
    assert.deepEqual(body, {request_id:message.requestId, destination:page, prompt:message.prompt});
  }
  assert.equal(calls.length, 3);
  assert.equal(settingsReads, 6);
});

test('an overdue Gemini approval holds even if the document suspended its deadline timer', async t => {
  t.mock.timers.enable({apis:['Date'], now:1000});
  const check = createDecisionListener({
    extensionId, isProtected:async () => true,
    fetchDecision:async () => {
      t.mock.timers.tick(25_001);
      return json({action:'ALLOW', reason_code:'public'});
    },
  });
  const result = await run(check, message);
  assert.deepEqual(result, {requestId:message.requestId, action:'HOLD',reason_code:'decision_timeout'});
});

test('a customized port is never retried against another server, even on error or stale approval', async () => {
  let saved = {};
  const storage = {
    async get() { return {...saved}; },
    async set(value) { saved = value; },
  };
  assert.equal((await readDecisionServer(storage)).port, DEFAULT_DECISION_PORT);
  for (const invalid of [1023, 65536, 18001.5, '18001', '127.0.0.1:18001', null]) {
    await assert.rejects(saveDecisionPort(storage, invalid));
  }
  await saveDecisionPort(storage, 21981);
  let calls = 0;
  function configured(serve) {
    return createDecisionListener({
      extensionId, isProtected:async () => true,
      getDecisionServer:() => readDecisionServer(storage),
      fetchDecision:async url => {
        calls++;
        assert.equal(url, 'http://127.0.0.1:21981/decisions');
        return serve();
      },
    });
  }
  assert.equal((await run(configured(() => { throw new TypeError('offline'); }))).action, 'HOLD');
  assert.equal((await run(configured(async () => {
    await saveDecisionPort(storage, 18001);
    await saveDecisionPort(storage, 21981);
    return json({action:'ALLOW', reason_code:'valid_reason'});
  }))).action, 'HOLD');
  saved = {geminiDecisionServer:{port:'localhost:18001'}};
  assert.equal((await run(configured(() => assert.fail('invalid setting must prevent sending')))).action, 'HOLD');
  assert.equal(calls, 2);
  await saveDecisionPort(storage, DEFAULT_DECISION_PORT);
  assert.equal((await readDecisionServer(storage)).port, DEFAULT_DECISION_PORT);
});
