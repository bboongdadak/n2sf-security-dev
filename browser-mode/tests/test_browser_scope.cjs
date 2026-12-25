// Exercise the packaged background script with synthetic Chrome tab snapshots.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const dir = path.join(__dirname,'../session-extension');
const root = 'https://chatgpt.com/';
const doc = '12345678-1234-1234-1234-123456789012';
const chat = '22222222-2222-2222-2222-222222222222';
const sender = {id:'demo',frameId:0,tab:{id:17},documentId:doc,url:root};
const listeners = [], requests = [];
let snapshots = [], reads = 0;
const context = vm.createContext({
  URL, AbortSignal, protectionActive:()=>true, token:'a'.repeat(64), setTimeout:fn=>setImmediate(fn),
  chrome:{
    runtime:{id:'demo',getURL:p=>'chrome-extension://demo/'+p,onMessage:{addListener:f=>listeners.push(f)}},
    tabs:{get:async id=>{
      assert.equal(id,17);reads++;
      const result=snapshots.length>1?snapshots.shift():snapshots[0];
      if(!result)throw Error('tab unavailable');
      return result;
    }}
  },
  fetch:async(url,opts)=>{
    assert.equal(opts.headers['X-N2SF-UI-Token'],'a'.repeat(64));
    assert.equal(url,'http://127.0.0.1:28882/ui-preflight');
    requests.push(JSON.parse(opts.body));
    return {ok:true,json:async()=>({state:'pending'})};
  }
});
context.importScripts=f=>vm.runInContext(fs.readFileSync(path.join(dir,f),'utf8'),context);
context.importScripts('guard_background.js');
async function send(tabs,source=sender,message={command:'guard-start',prompt:'sample'}){
  snapshots=tabs;reads=0;requests.length=0;
  return new Promise(resolve=>{
    assert.equal(listeners.some(fn=>fn(message,source,resolve)===true),true);
  });
}
(async()=>{
  const state=await send([{url:root}],sender,{command:'guard-state'});
  assert.equal(state.reviewProtocol,1);
  assert.equal(requests.length,0);
  for(const [url,id] of [[root,'new'],[root+'?model=demo','new'],[root+'c/'+chat,chat],[root+'c/'+chat+'/',chat]]){
    assert.equal((await send([{url}])).state,'pending');
    assert.deepEqual(requests,[{prompt:'sample',scope:{client:'17:'+doc,chat_id:id}}]);
  }
  for(const first of [null,{}, {url:root,pendingUrl:root+'c/'+chat}]){
    await send([first,{url:root+'c/'+chat}],{...sender,documentId:'b'.repeat(32)});
    assert.equal(reads,2);
    assert.deepEqual(requests,[{prompt:'sample',scope:{client:'17:'+'b'.repeat(32),chat_id:chat}}]);
  }
  for(const [url,documentId,reason] of [
    [root,undefined,'scope_document_missing'],[root,'invalid','scope_document_invalid'],
    [root+'g/demo',doc,'scope_route_unsupported'],['https://example.org/',doc,'scope_route_unsupported'],
    [root+'c/local-chatgpt:demo',doc,'scope_binding_pending'],[undefined,doc,'scope_tab_unavailable']
  ]){
    const result=await send([{url}],{...sender,documentId});
    assert.equal(result.action,'HOLD');assert.equal(result.may_submit,false);
    assert.equal(result.scope_detail,reason);
    assert.deepEqual(requests,[{prompt:'sample',scope_error:reason}]);
  }
  const bind={command:'guard-bind',grant_id:'a'.repeat(32)};
  assert.equal((await send([{url:root}],sender,bind)).bound,false);
  assert.equal(requests.length,0);
  await send([{url:root+'c/'+chat+'/'}],sender,bind);
  assert.deepEqual(requests,[{bind_scope:{client:'17:'+doc,chat_id:chat},root_grant:bind.grant_id}]);
  const cancel={command:'guard-cancel-review',job_id:'ui-'+'a'.repeat(32)};
  await send([{url:root}],sender,cancel);
  assert.deepEqual(requests,[{cancel_review:cancel.job_id}]);
  for(const job_id of ['invalid', [cancel.job_id], cancel.job_id+'x']){
    assert.equal((await send([{url:root}],sender,{...cancel,job_id})).error,'invalid_input');
    assert.equal(requests.length,0);
  }
  assert.equal(listeners[0](cancel,{...sender,frameId:1},()=>assert.fail()),false);
  const confirm={command:'guard-confirm-review',job_id:cancel.job_id,scope:{client:'stale',chat_id:'new'}};
  await send([{url:root+'c/'+chat}],sender,confirm);
  assert.deepEqual(requests,[{confirm_review:confirm.job_id,scope:{client:'17:'+doc,chat_id:chat}}]);
  const result=await send([{url:root+'g/demo'}],sender,confirm);
  assert.equal(result.may_submit,false);
  assert.equal(result.reason_code,'review_context_changed');
  assert.deepEqual(requests,[{cancel_review:cancel.job_id}]);
  console.log('PASS: browser scope, temporary URL lookup, no duplicate submissions, unrecognized pages held, binding and cancellation');
})().catch(e=>{console.error(e);process.exitCode=1});
