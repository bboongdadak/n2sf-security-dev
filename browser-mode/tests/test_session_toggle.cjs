const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const dir = path.join(__dirname,'../session-extension');
const baseline={levelOfControl:'controllable_by_this_extension',value:{mode:'system'}};
let cfg=structuredClone(baseline), healthy=true, sets=0, clears=0, listener, corrupt=false;
let reads=0;
const listeners=[];
const context=vm.createContext({
  chrome:{tabs:{query:async()=>[]},proxy:{settings:{onChange:{addListener:()=>{}},get:async()=>structuredClone(cfg),set:async({scope,value})=>{
    assert.equal(scope,'regular_only'); sets++; cfg={levelOfControl:'controlled_by_this_extension',value:structuredClone(value)};
    if(corrupt) cfg.value.pacScript.mandatory=false;
  },clear:async({scope})=>{assert.equal(scope,'regular_only');clears++;cfg=structuredClone(baseline);}}},runtime:{id:'demo',getURL:p=>'chrome-extension://demo/'+p,onMessage:{addListener:f=>{listeners.push(f);listener=(...args)=>listeners.some(fn=>fn(...args)===true);}}}},
  fetch:async(url,opts)=>{assert.equal(url,'http://127.0.0.1:28883/health');assert.equal(opts.credentials,'omit');reads++;if(!healthy)throw Error('offline');return {ok:true,json:async()=>({status:'ok'})};},
  AbortSignal,console
});
context.importScripts=f=>vm.runInContext(fs.readFileSync(path.join(dir,f),'utf8'),context);
vm.runInContext(fs.readFileSync(path.join(dir,'background.js'),'utf8'),context);
const sender={id:'demo',url:'chrome-extension://demo/popup.html'};
const send=command=>new Promise(resolve=>{assert.equal(listener({command},sender,resolve),true);});
const eq=(a,b)=>assert.deepEqual(JSON.parse(JSON.stringify(a)),b);
(async()=>{
 assert.equal(sets,0); assert.equal(clears,0); // no startup changes
 let r=await send('status');assert.equal(r.state,'OFF');assert.equal(r.dashboardAvailable,true);
 r=await send('on');assert.equal(r.state,'ON');assert.equal(r.proxy.mandatory,true);assert.equal(r.proxy.pacMatches,true);assert.equal(sets,1);
 const sandbox={};vm.createContext(sandbox);vm.runInContext(cfg.value.pacScript.data,sandbox);
 assert.equal(sandbox.FindProxyForURL('https://chatgpt.com','chatgpt.com'),'PROXY 127.0.0.1:28881');
 for(const h of ['example.com','auth.openai.com','chatgpt.com.evil','127.0.0.1'])assert.equal(sandbox.FindProxyForURL('https://'+h,h),'DIRECT');
 await send('on');assert.equal(sets,1);
 healthy=false;r=await send('status');assert.equal(r.state,'DEGRADED');assert.equal(clears,0);assert.equal(r.proxy.pacMatches,true);
 r=await send('off');assert.equal(r.state,'OFF');assert.equal(clears,1);eq(cfg,baseline);
 r=await send('on');assert.match(r.error,/unavailable/);assert.equal(sets,1);eq(cfg,baseline);
 healthy=true;cfg={levelOfControl:'controlled_by_other_extensions',value:{mode:'pac_script'}};
 r=await send('on');assert.match(r.error,/Existing proxy/);r=await send('off');assert.equal(r.state,'CONFLICT');assert.equal(clears,1);
 cfg={levelOfControl:'controlled_by_this_extension',value:{mode:'pac_script',pacScript:{data:'foreign',mandatory:true}}};
 r=await send('off');assert.equal(r.state,'CONFLICT');assert.equal(clears,1);
 cfg=structuredClone(baseline);corrupt=true;r=await send('on');assert.match(r.error,/installation failed/);assert.equal(clears,2);eq(cfg,baseline);
 corrupt=false;r=await send('on');assert.equal(r.state,'ON');r=await send('off');assert.equal(r.state,'OFF');eq(cfg,baseline);
 assert.equal(listener({command:'on'},{id:'external',url:'https://example.com'},()=>{throw Error('unexpected reply');}),false);
 assert.equal(listener({command:'start'},sender,()=>{throw Error('unexpected reply');}),false);
 console.log('PASS: startup OFF, mandatory PAC/readback, host selection, repeat ON, degraded retains PAC, explicit OFF, offline ON refusal, foreign proxy preservation, rollback, unauthorized commands');
})().catch(e=>{console.error(e);process.exitCode=1});
