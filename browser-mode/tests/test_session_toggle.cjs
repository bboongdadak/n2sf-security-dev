const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {createHash} = require('node:crypto');
const dir = path.join(__dirname,'../session-extension');
const read = file=>fs.readFileSync(path.join(dir,file),'utf8');
const inspectorId = createHash('sha256').update(Buffer.from(JSON.parse(read('manifest.json')).key,'base64'))
  .digest('hex').slice(0,32).replace(/./g, c=>String.fromCharCode(97+parseInt(c,16)));
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const makeEvent=()=>{
  const listeners=[];
  return {addListener:f=>listeners.push(f), send:(...args)=>listeners.map(f=>f(...args))};
};
function setup() {
  const packets=[],timers=[],retries=[],ports=[],session='a'.repeat(32);
  let now=1000,route=true;
  const chrome={
    tabs:{query:async()=>[]},
    runtime:{id:inspectorId,getURL:p=>'chrome-extension://'+inspectorId+'/'+p,onMessage:makeEvent(),
      onStartup:makeEvent(),onInstalled:makeEvent(),connectNative:name=>{
        assert.equal(name,'com.n2sf.session');
        const port={onMessage:makeEvent(),onDisconnect:makeEvent(),
          postMessage:msg=>packets.push(JSON.parse(JSON.stringify(msg))),
          disconnect:()=>port.onDisconnect.send()};
        ports.push(port);
        return port;
      }},
    alarms:{create(){},onAlarm:makeEvent()}
  };
  const context=vm.createContext({chrome,AbortSignal,URL,Date:{now:()=>now},
    setTimeout:fn=>retries.push(fn),setInterval:(fn,ms)=>{assert.equal(ms,3000); timers.push(fn);},
    fetch:async (url,opts)=>{
      assert.equal(url,'http://n2sf-guard.invalid/session');
      assert.equal(opts.credentials,'omit');
      if(!route)throw Error('no route');
      return {ok:true,json:async()=>({session})};
    }
  });
  context.importScripts=(...files)=>files.forEach(file=>vm.runInContext(read(file),context));
  vm.runInContext(read('background.js'),context);
  return {context,chrome,packets,timers,retries,ports,setRoute:b=>route=b,advance:ms=>now+=ms};
}
(async()=>{
  const pac=vm.createContext({});
  vm.runInContext(read('pac.js'),pac);
  for(const host of ['chatgpt.com','CHATGPT.COM.','app.chatgpt.com','n2sf-guard.invalid']){
    assert.equal(pac.FindProxyForURL('',host),'PROXY 127.0.0.1:28881');
  }
  for(const host of ['chatgpt.com.example','mychatgpt.com','auth.openai.com','127.0.0.1']){
    assert.equal(pac.FindProxyForURL('',host),'DIRECT');
  }
  assert(!JSON.parse(read('manifest.json')).permissions.includes('proxy'));
  assert.match(read('popup.html'),/type="password" autocomplete="off"/);
  assert.match(read('popup.html'),/<label for="password">확장 프로그램 전용 관리자 비밀번호<\/label>/);
  assert.match(read('popup.html'),/<\/form>\s*<p id="feedback" role="alert">/);
  assert.doesNotMatch(read('popup.js'),/localStorage|sessionStorage|chrome\.storage|fetch\(/);
  assert(!JSON.parse(read('manifest.json')).permissions.includes('management'));
  assert(JSON.parse(read('manifest.json')).permissions.includes('nativeMessaging'));
  const main=setup();
  await tick();
  assert.deepEqual(main.packets,[{state:'ready',session:'a'.repeat(32)}]);
  const sender={id:inspectorId,url:main.chrome.runtime.getURL('popup.html')};
  const send=(command,resolve,from=sender)=>main.chrome.runtime.onMessage.send({command},from,resolve).some(Boolean);
  const status=()=>new Promise(resolve=>assert(send('status',resolve)));
  for(const command of ['on','off','start'])assert.equal(send(command,assert.fail),false);
  assert.equal(send('status',assert.fail,{...sender,id:'other'}),false);
  assert.equal((await status()).active,false);
  const active=()=>main.ports.at(-1).onMessage.send({active:true,token:'a'.repeat(64)});
  active();
  assert.equal((await status()).active,true);
  assert.equal((await status()).chatGuard,'no_chat');
  main.chrome.tabs.query=async()=>[{id:17}];
  main.chrome.tabs.sendMessage=async()=>{throw Error('missing content script');};
  assert.equal((await status()).chatGuard,'missing');
  main.chrome.tabs.sendMessage=async()=>({ready:true});
  assert.equal((await status()).chatGuard,'ready');
  main.advance(6000);
  assert.equal((await status()).active,false);
  active();
  assert.equal((await status()).active,false);
  main.timers[0]();await tick();active();
  assert.equal((await status()).active,true);
  main.chrome.runtime.onStartup.send();main.chrome.runtime.onInstalled.send();
  assert.equal(main.ports.length,1);
  main.ports[0].disconnect();
  assert.equal((await status()).active,false);
  main.retries[0]();await tick();
  assert.equal(main.ports.length,2);
  main.ports[0].onMessage.send({active:true,token:'a'.repeat(64)});
  assert.equal((await status()).active,false);
  active();
  main.setRoute(false);main.timers[0]();await tick();
  assert.deepEqual(main.packets.at(-1),{state:'route_failed'});
  main.ports[1].onMessage.send({active:false});
  assert.equal((await status()).active,false);
  main.setRoute(true);main.timers[0]();await tick();active();
  assert.equal((await status()).active,true);
  main.advance(3000);main.timers[0]();await tick();
  const sent=main.packets.length;
  main.advance(3000);main.timers[0]();await tick();
  assert.equal(main.packets.length,sent);
  assert.equal((await status()).active,false);
  main.advance(3000);main.timers[0]();await tick();
  active();
  assert.equal((await status()).active,false);
  assert.equal(main.retries.length,2);
  // Only the extension popup can request a mode change on a verified native port.
  const admin=setup();await tick();
  const adminPort=admin.ports[0];
  const activeReply={active:true,token:'c'.repeat(64)};
  const ack=reply=>adminPort.onMessage.send(reply);
  ack(activeReply);
  const pwd='temporary-value-for-test';
  const request=action=>({command:'admin-change',action,password:pwd});
  const message=(data,from,callback)=>admin.chrome.runtime.onMessage.send(data,from,callback).some(Boolean);
  for(const from of [{...sender,url:'https://chatgpt.com/'},{...sender,id:'other'}, {...sender,url:sender.url+'?x'}])
    assert(!message(request('disable'),from,assert.fail));
  assert(!message({command:'admin-change',action:'disable'},sender,assert.fail));
  assert.equal(admin.packets.length,1);
  const getState=()=>new Promise(resolve=>assert(message({command:'status'},sender,resolve)));
  const change=action=>new Promise(resolve=>message(request(action),sender,resolve));
  const rejected=change('disable');await tick();
  assert.deepEqual(admin.packets.at(-1).admin,{action:'disable',password:pwd});
  assert.equal((await change('disable')).result,'busy');
  ack({...activeReply,admin_result:'wrong_password'});
  assert.equal((await rejected).result,'wrong_password');
  assert((await getState()).active);
  admin.timers[0]();await tick();
  const pause=change('disable');await tick();
  assert(!admin.packets.at(-1).admin);
  ack(activeReply);await tick();
  assert.equal(admin.packets.at(-1).admin.action,'disable');
  ack({active:false,pause_seconds:180,admin_result:'ok'});
  assert.deepEqual({...await pause},{result:'ok',active:false,pauseSeconds:180});
  const paused=await getState();
  assert(!paused.active && paused.pauseSeconds===180);
  assert(!JSON.stringify(paused).includes(pwd) && !('token' in paused));
  assert.equal(await vm.runInContext('guardMode()',admin.context),'OFF');
  assert.equal((await change('disable')).result,'state_changed');
  admin.advance(3000);admin.timers[0]();await tick();
  assert(!admin.packets.at(-1).admin);
  ack({active:false,pause_seconds:177});
  const restart=change('enable');await tick();
  assert.equal(admin.packets.at(-1).admin.action,'enable');
  ack({...activeReply,admin_result:'ok'});
  assert.deepEqual({...await restart},{result:'ok',active:true,pauseSeconds:0});
  assert.equal(await vm.runInContext('guardMode()',admin.context),'ON');
  const lost=change('disable');await tick();
  adminPort.disconnect();
  assert.deepEqual({...await lost},{result:'link_lost',active:false,pauseSeconds:0});
  assert.equal(await vm.runInContext('guardMode()',admin.context),'UNKNOWN');
  assert.doesNotMatch(read('popup.html'),/<a |28883|id="refresh"/);
  let updateStatus;
  const controls=Object.fromEntries(['state','detail','manager','password','toggle','feedback','time']
    .map(name=>[name,{value:'',dataset:{}}]));
  let current={active:false},valid=false,disconnect=false;
  vm.runInNewContext(read('popup.js'),{document:{body:{dataset:{}},getElementById:id=>controls[id]},
    chrome:{runtime:{sendMessage:async msg=>{
      if(msg.command==='status')return current;
      assert.equal(msg.password,pwd);
      if(disconnect)throw Error('disconnected');
      if(!valid)return {result:'wrong_password',...current};
      current=msg.action==='disable'?{active:false,pauseSeconds:180}:{active:true};
      return {result:'ok',...current};
    }}},setInterval(fn){updateStatus=fn;}});
  await tick();
  assert(controls.manager.hidden && controls.toggle.disabled);
  current={active:true};await updateStatus();
  assert(!controls.manager.hidden);
  const submit=async()=>{
    controls.password.value=pwd;
    controls.password.oninput();
    await controls.manager.onsubmit({preventDefault(){}});
    assert.equal(controls.password.value,'');
    assert(!controls.feedback.textContent.includes(pwd));
  };
  await submit();
  assert.match(controls.feedback.textContent,/일치하지/);
  const stale=current;
  let finishPoll;
  current=new Promise(resolve=>finishPoll=resolve);
  const inFlight=updateStatus();
  valid=true;await submit();
  assert.equal(controls.feedback.dataset.error,'false');
  assert.match(controls.feedback.textContent,/3분간 중지/);
  finishPoll(stale);
  await inFlight;
  assert.equal(controls.feedback.dataset.error,'false');
  assert.match(controls.feedback.textContent,/3분간 중지/);
  assert.equal(controls.time.textContent,'3:00');
  assert(!controls.manager.hidden);
  assert.equal(controls.toggle.textContent,'검사 다시 시작');
  await submit();
  assert.equal(controls.toggle.textContent,'검사 3분 중지');
  assert(controls.time.hidden && !controls.manager.hidden);
  disconnect=true;await submit();
  assert(controls.manager.hidden && controls.toggle.disabled);
  assert.match(controls.feedback.textContent,/보호 연결/);
  await updateStatus();
  assert(!controls.manager.hidden && controls.toggle.disabled);
  assert.match(controls.feedback.textContent,/보호 연결/);
  disconnect=false;await submit();
  assert.equal(controls.feedback.dataset.error,'false');
  current={active:false};await updateStatus();
  assert(controls.manager.hidden && controls.toggle.disabled);
  assert.equal(controls.feedback.textContent,'');
  const dashboard=fs.readFileSync(path.join(__dirname,'../../dashboard/dist/assets/protection-alert.js'),'utf8');
  let response={active:null},beeps=0,next;
  const banner={style:{},setAttribute(){}},events={};
  class AudioContext {
    state='running';currentTime=0;
    createOscillator(){return {frequency:{},connect(){},start(){beeps++;},stop(){}};}
    createGain(){return {gain:{exponentialRampToValueAtTime(){}},connect(){}};}
  }
  vm.runInNewContext(dashboard,{document:{createElement:()=>banner,body:{prepend(){}}},
    window:{AudioContext,addEventListener:(k,f)=>events[k]=f},AudioContext,AbortSignal,
    fetch:async()=>({ok:true,json:async()=>response}),setTimeout:f=>next=f});
  await tick();assert(banner.hidden);
  response.active={id:1,session_id:'s',reason_code:'extension_signal_lost',detected_at:new Date().toISOString()};
  await next();assert(!banner.hidden);assert.match(banner.textContent,/신호/);
  await events.pointerdown();await next();assert.equal(beeps,1);
  response.active=null;await next();assert(banner.hidden);
  console.log('PASS: fixed routing, startup, one inspector, missing ACK, revoked link, password-controlled pause, popup, alert and recovery');
})().catch(e=>{console.error(e);process.exitCode=1;});
