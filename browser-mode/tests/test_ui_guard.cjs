const assert=require('node:assert/strict');const vm=require('node:vm');const fs=require('node:fs');const path=require('node:path');
const src=fs.readFileSync(path.join(__dirname,'../session-extension/guard.js'),'utf8');
const pickerSource=fs.readFileSync(path.join(__dirname,'../session-extension/attachment_picker.js'),'utf8');
class Element {constructor(kind){this.kind=kind;this.isConnected=false;this.children=[];this.style={};}closest(sel){return (this.kind==='editor'&&sel.includes('prompt-textarea'))||(this.kind==='send'&&sel.includes('send-button'))?this:null;}append(...c){this.children.push(...c);c.forEach(x=>x.isConnected=true);}attachShadow(){const x=new Element('shadow');this.shadow=x;return x;}getClientRects(){return [{}];}getBoundingClientRect(){return {left:100,right:400,top:500,bottom:560,width:300,height:60};}
   setAttribute(name,value){this[name]=value;}
   hasAttribute(name){return Object.hasOwn(this,name);}
   showModal(){assert.equal(this.kind,'dialog');this.open=true;}
   close(){this.open=false;this.onclose();}
   remove(){this.isConnected=false;}}
class HTMLFormElement extends Element {querySelector(){return editor;}}
const editor=new Element('editor');editor.innerText='synthetic';editor.isConnected=true;editor.isContentEditable=true;const send=new Element('send');const other=new Element('other');const body=new Element('body');const listeners={};let state='UNKNOWN',calls=[],replyMode,verdict='BLOCK';
const runtime={id:'demo',sendMessage:async m=>{calls.push(m);if(m.command==='guard-state')return {mode:state,reviewProtocol:1};if(m.command==='guard-start')return {state:'pending',job_id:'ui-'+'a'.repeat(32)};return {state:'done',action:verdict,reason_code:'original_grade_restricted',may_submit:false};},onMessage:{addListener:f=>replyMode=f}};
const ctx=vm.createContext({Element,HTMLFormElement,document:{body,documentElement:body,createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),querySelector:()=>editor,querySelectorAll:s=>s.includes('prompt-textarea')?[editor]:[send],addEventListener(){}},window:{innerWidth:1000,innerHeight:800,addEventListener:(n,f)=>listeners[n]=f},chrome:{runtime},location:{origin:'https://chatgpt.com',href:'https://chatgpt.com/'},setTimeout:f=>setImmediate(f),Date,console});
ctx.navigator={userActivation:{isActive:true}};
let picker;
Element.prototype.click=function(){assert.equal(this.kind,'input');picker=this;};
vm.runInContext(src,ctx);
let pageOpens=0;
class PageInput {
  constructor(type){this.type=type;}
  click(){pageOpens++;}
  showPicker(){pageOpens++;}
}
const page={
  dispatchEvent(e){listeners[e.type](e);return !e.defaultPrevented;},
  async showOpenFilePicker(){pageOpens++;return [];}
};
vm.runInNewContext(pickerSource,{HTMLInputElement:PageInput,window:page,Event,DOMException});
const pageFile=new PageInput('file');
function event(type,target,extra={}){return {type,target,key:'Enter',preventDefault(){this.prevented=true},stopImmediatePropagation(){this.stopped=true},composedPath(){return [target]},...extra};}
const tick=()=>new Promise(r=>setImmediate(r));
const file=new Element('file'),voice=new Element('voice');
file.closest=selector=>selector.includes('input[type="file"]')?file:null;
voice.closest=selector=>selector.includes('composer-speech-button')?voice:null;
const mediaEvents=()=>[
  event('click',file),event('click',voice),event('change',file),
  event('drop',editor,{dataTransfer:{types:['Files']}}),
  event('paste',editor,{clipboardData:{types:['text/plain','Files']}})
];
(async()=>{await tick();let e=event('click',send);listeners.click(e);assert(e.prevented&&e.stopped);assert(!calls.some(x=>x.command==='guard-start'));
for(const ev of mediaEvents()){listeners[ev.type](ev);assert(ev.prevented&&ev.stopped);}
await tick();
state='ON';replyMode({command:'guard-mode',mode:'ON'},{id:'demo'});e=event('click',send);listeners.click(e);assert(e.prevented&&e.stopped);await tick();await tick();assert.equal(calls.filter(x=>x.command==='guard-start').length,1);assert.equal(calls.find(x=>x.command==='guard-start').prompt,'synthetic');
const blocked=body.children.at(-1);
const dialog=blocked.shadow.children[1];
assert.equal(dialog.kind,'dialog');
assert.equal(dialog.open,true);
assert.equal(dialog['data-action'],'BLOCK');
const [header,message,panel,close]=dialog.children;
assert.equal(header.children.at(-1).textContent,'전송 차단');
assert.match(message.textContent,/보호 대상 정보/);
assert.doesNotMatch(message.textContent,/original_grade_restricted/);
assert.equal(panel.children[0].textContent,'에러 코드');
assert.equal(panel.children[1].textContent,'original_grade_restricted');
assert.equal(close.textContent,'확인');
close.onclick();
assert.equal(blocked.isConnected,false);
assert.equal(editor.innerText,'synthetic');
pageFile.click();
const firstPicker=picker;
assert.equal(firstPicker.type,'file');
firstPicker.files=[{name:'untrusted.txt',size:2}];
firstPicker.onchange({isTrusted:false});
pageFile.showPicker();
assert.notEqual(firstPicker,picker);
const initialHref=ctx.location.href;
ctx.location.href+='c/other';
picker.files=[{name:'previous-chat.txt',size:2}];
picker.onchange({isTrusted:true});
ctx.location.href=initialHref;
await assert.rejects(page.showOpenFilePicker(),{name:'AbortError'});
assert.equal(pageOpens,0);
new PageInput('checkbox').click();
assert.equal(pageOpens,1);
for(const ev of mediaEvents()){
  listeners[ev.type](ev);
  assert(ev.prevented&&ev.stopped);
  if(ev.type==='click'&&ev.target===file){
    assert.equal(picker.type,'file');
    assert.equal(picker.multiple,true);
    assert.equal(picker.isConnected,false);
    assert.equal(picker.webkitdirectory,undefined);
    continue;
  }
  const media=body.children.at(-1).shadow.children[1];
  assert.equal(media['data-action'],'BLOCK');
  assert.equal(media.open,true);
  assert.equal(media.children.some(x=>x.kind==='section'),false);
}
assert.equal(file.value,'');
for(const ev of [event('paste',editor,{clipboardData:{types:['text/plain']}}),event('drop',editor,{dataTransfer:{types:['text/plain']}}),event('keydown',other)]){
  listeners[ev.type](ev);assert(!ev.prevented);
}
assert.equal(calls.filter(x=>x.command==='guard-start').length,1);
for(const extra of [{shiftKey:true},{isComposing:true},{keyCode:229}]){e=event('keydown',editor,extra);listeners.keydown(e);assert(!e.prevented)}
e=event('click',other);listeners.click(e);assert(!e.prevented);
verdict='ALLOW';e=event('keydown',editor);listeners.keydown(e);assert(e.prevented&&e.stopped);await tick();await tick();assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
assert.equal(calls.filter(x=>x.command==='guard-start').at(-1).attachments,undefined);
replyMode({command:'guard-mode',mode:'UNKNOWN'},{id:'demo'});e=event('submit',new HTMLFormElement('form'));listeners.submit(e);assert(e.prevented&&e.stopped);assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
replyMode({command:'guard-mode',mode:'OFF'},{id:'other'});
e=event('click',send);listeners.click(e);assert(e.prevented);await tick();
state='OFF';replyMode({command:'guard-mode',mode:'OFF'},{id:'demo'});
pageFile.click();pageFile.showPicker();
assert.deepEqual(await page.showOpenFilePicker(),[]);
assert.equal(pageOpens,4);
for(const ev of [event('click',send),event('keydown',editor),...mediaEvents()]){
  listeners[ev.type](ev);assert(!ev.prevented);
}
assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
state='ON';replyMode({command:'guard-mode',mode:'ON'},{id:'demo'});
e=event('click',send);listeners.click(e);assert(e.prevented);
console.log('PASS: unverified/protected, administrator pause/reactivation, file, voice, paste, drop, Enter, IME/Shift+Enter, unrelated input, unknown state');})().catch(e=>{console.error(e);process.exitCode=1});
