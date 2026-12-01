import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {test} from "node:test";

test("queued observations replay the same event and decision IDs without including prompt text", async t => {
  const entries = {};
  const posted = [];
  const extensionId = "a".repeat(32);
  const dashboardsNotified = [];
  const localTabs = [
    {id:1, url:"http://127.0.0.1:8765/"},
    {id:2, url:"http://127.0.0.1:8765/?request=" + randomUUID()},
    {id:3, url:"http://127.0.0.1:8765/?q=gemini.google.com"},
    {id:4, url:"http://127.0.0.1:8765/api/requests"},
    {id:5, url:"http://127.0.0.1:18001/"},
  ];
  let token;
  let listener;
  globalThis.chrome = {
    runtime:{id:extensionId, onMessage:{addListener(fn) {listener = fn;}}, onStartup:{addListener() {}}},
    storage:{
      local:{get:async () => ({...entries}), set:async values => Object.assign(entries, values),
        remove:async key => {delete entries[key];}},
      session:{get:async () => ({observerToken:token}), set:async value => {token = value.observerToken;}},
    },
    alarms:{create() {}, get:async () => ({}), clear:async () => true, onAlarm:{addListener() {}}},
    tabs:{
      query:async () => localTabs,
      sendMessage:async (id, {type}) => { dashboardsNotified.push({id,type}); },
    },
  };
  t.after(() => {delete globalThis.chrome;});
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    const record = JSON.parse(options.body);
    posted.push(record);
    if (posted.length === 1) throw new Error("connection lost during receipt");
    return Response.json({id:record.request_id, created:false});
  });
  await import("../src/browser-audit.js");
  const provider = {id:extensionId,frameId:0,tab:{id:17},url:"https://gemini.google.com/app"};
  const send = (message, sender) => new Promise(resolve => {
    assert.equal(listener(message, sender, resolve), true);
  });
  const decisionId = randomUUID();
  const observation = {type:"browser-decision",reason:"draft_changed",decisionRequestId:decisionId};
  assert.equal(listener({...observation,decisionRequestId:"bad id"},provider,() => {}),false);
  await send({...observation,prompt:"local fixture prompt",replacement:"local fixture replacement"},provider);
  const [queued] = Object.values(entries);
  assert.deepEqual(Object.keys(queued).sort(),
    ["decision_request_id","observed_at","provider","reason","request_id"]);
  assert.equal(queued.decision_request_id, decisionId);
  assert.notEqual(queued.request_id, decisionId);
  assert.equal(queued.reason, "draft_changed");
  const link = {type:"audit-link",token:"a".repeat(64)};
  for (const tab of localTabs.slice(3)) {
    assert.equal(listener(link,{...provider,url:tab.url},() => {}),false);
  }
  await send(link,{...provider,url:localTabs[1].url});
  await send(link,{...provider,url:localTabs[2].url});
  assert.deepEqual(dashboardsNotified.filter(item => item.type === "audit-committed").map(item => item.id),[1,2,3]);
  assert.deepEqual(posted,[queued,queued]);
  assert.deepEqual(entries,{});
  await send({type:"browser-decision",reason:"unsupported_input"},provider);
  assert.ok(!Object.hasOwn(posted.at(-1),"decision_request_id"));
});
