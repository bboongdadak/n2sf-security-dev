const assert=require('node:assert/strict');const vm=require('node:vm');const fs=require('node:fs');const path=require('node:path');
const src=fs.readFileSync(path.join(__dirname,'../session-extension/guard.js'),'utf8');
class Element {constructor(kind){this.kind=kind;this.isConnected=false;this.children=[];this.style={};}closest(sel){return (this.kind==='editor'&&sel.includes('prompt-textarea'))||(this.kind==='send'&&sel.includes('send-button'))?this:null;}append(...c){this.children.push(...c);c.forEach(x=>x.isConnected=true);}attachShadow(){const x=new Element('shadow');this.shadow=x;return x;}getClientRects(){return [{}];}getBoundingClientRect(){return {left:100,right:400,top:500,bottom:560,width:300,height:60};}setAttribute(){}remove(){this.isConnected=false;}}
class HTMLFormElement extends Element {querySelector(){return editor;}}
const editor=new Element('editor');editor.innerText='synthetic';editor.isConnected=true;editor.isContentEditable=true;const send=new Element('send');const other=new Element('other');const body=new Element('body');const listeners={};let state='UNKNOWN',calls=[],replyMode,verdict='BLOCK';
const runtime={id:'demo',sendMessage:async m=>{calls.push(m);if(m.command==='guard-state')return {mode:state};if(m.command==='guard-start')return {state:'pending',job_id:'ui-'+'a'.repeat(32)};return {state:'done',action:verdict,reason_code:'test_reason',may_submit:false};},onMessage:{addListener:f=>replyMode=f}};
const ctx=vm.createContext({Element,HTMLFormElement,document:{body,documentElement:body,createElement:t=>new Element(t),querySelector:()=>editor,querySelectorAll:s=>s.includes('prompt-textarea')?[editor]:[send],addEventListener(){}},window:{innerWidth:1000,innerHeight:800,addEventListener:(n,f)=>listeners[n]=f},chrome:{runtime},location:{origin:'https://chatgpt.com',href:'https://chatgpt.com/'},setTimeout:f=>setImmediate(f),Date,console});
vm.runInContext(src,ctx);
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
for(const ev of mediaEvents()){
  listeners[ev.type](ev);
  assert(ev.prevented&&ev.stopped);
  assert.equal(body.children.at(-1).shadow.children[1].children[0].textContent,'BLOCK');
}
assert.equal(file.value,'');
for(const ev of [event('paste',editor,{clipboardData:{types:['text/plain']}}),event('drop',editor,{dataTransfer:{types:['text/plain']}}),event('keydown',other)]){
  listeners[ev.type](ev);assert(!ev.prevented);
}
assert.equal(calls.filter(x=>x.command==='guard-start').length,1);
for(const extra of [{shiftKey:true},{isComposing:true},{keyCode:229}]){e=event('keydown',editor,extra);listeners.keydown(e);assert(!e.prevented)}
e=event('click',other);listeners.click(e);assert(!e.prevented);
verdict='ALLOW';e=event('keydown',editor);listeners.keydown(e);assert(e.prevented&&e.stopped);await tick();await tick();assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
replyMode({command:'guard-mode',mode:'UNKNOWN'},{id:'demo'});e=event('submit',new HTMLFormElement('form'));listeners.submit(e);assert(e.prevented&&e.stopped);assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
replyMode({command:'guard-mode',mode:'OFF'},{id:'other'});
e=event('click',send);listeners.click(e);assert(e.prevented);await tick();
state='OFF';replyMode({command:'guard-mode',mode:'OFF'},{id:'demo'});
for(const ev of [event('click',send),event('keydown',editor),...mediaEvents()]){
  listeners[ev.type](ev);assert(!ev.prevented);
}
assert.equal(calls.filter(x=>x.command==='guard-start').length,2);
state='ON';replyMode({command:'guard-mode',mode:'ON'},{id:'demo'});
e=event('click',send);listeners.click(e);assert(e.prevented);
console.log('PASS: unverified/protected, administrator pause/reactivation, file, voice, paste, drop, Enter, IME/Shift+Enter, unrelated input, unknown state');})().catch(e=>{console.error(e);process.exitCode=1});
