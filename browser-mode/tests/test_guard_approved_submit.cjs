// The content script runs in a mocked DOM; no real ChatGPT is contacted.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const code=fs.readFileSync(path.join(__dirname,'../session-extension/guard.js'),'utf8');
const grant='a'.repeat(32),tick=()=>new Promise(r=>setImmediate(r));
async function scenario(action,{changeDraft=false,noButton=false,apiError=false}={}){
 const listeners={},calls=[];let clicks=0,submitted=[];
 class Element {
   constructor(kind){this.kind=kind;this.style={};this.children=[];this.isConnected=true;}
   closest(s){return this.kind==='editor'&&s.includes('prompt-textarea')||this.kind==='send'&&s.includes('send-button')?this:null;}
   append(...els){this.children.push(...els);} attachShadow(){return new Element('shadow');}setAttribute(){}getAttribute(){return null;}
   getBoundingClientRect(){return {left:100,right:400,top:500,bottom:560,width:300,height:60};}getClientRects(){return [{}];}focus(){document.activeElement=this;}contains(el){return this===el;}remove(){this.isConnected=false;}
 }
 class Form extends Element{querySelector(){return editor;}}
 const editor=new Element('editor'),button=new Element('send'),form=new Form('form'),body=new Element('body');
 editor.innerText='synthetic';editor.isContentEditable=true;button.form=form;
 function event(type,target,extras={}){return {type,target,composedPath(){return [target]},preventDefault(){this.prevented=true},stopImmediatePropagation(){this.stopped=true},...extras};}
 button.click=()=>{clicks++;const c=event('click',button);listeners.click(c);assert(!c.prevented);const s=event('submit',form,{submitter:button});listeners.submit(s);assert(!s.prevented);submitted.push(editor.innerText);};
 const runtime={id:'demo',onMessage:{addListener(){}},sendMessage:async m=>{
   calls.push(m);
   if(m.command==='guard-state')return {mode:'ON'};
   if(m.command==='guard-cancel')return {cancelled:true};
   if(apiError)return {error:'analysis_busy'};
   if(changeDraft)editor.innerText='changed';
   if(action==='BLOCK'||action==='HOLD')return {state:'done',action,reason_code:'test_reason',may_submit:false};
   return {state:'done',action,reason_code:'test_reason',may_submit:true,approved_prompt:action==='MASK'?'masked':'synthetic',grant_id:grant};
 }};
 const document={body,documentElement:body,createElement:k=>new Element(k),querySelector:()=>editor,querySelectorAll:s=>s.includes('prompt-textarea')?[editor]:(noButton?[]:[button]),hidden:false,activeElement:editor,addEventListener(){},createRange:()=>({selectNodeContents(){}}),execCommand:(cmd,ui,text)=>{assert.equal(cmd,'insertText');editor.innerText=text;listeners.input(event('input',editor,{isTrusted:true}));return true;}};
 const window={innerWidth:1000,innerHeight:800,addEventListener:(n,f)=>listeners[n]=f,getSelection:()=>({removeAllRanges(){},addRange(){},toString(){return editor.innerText;}})};
 vm.runInContext(code,vm.createContext({Element,HTMLFormElement:Form,document,window,location:{origin:'https://chatgpt.com',href:'https://chatgpt.com/'},chrome:{runtime},setTimeout:f=>setImmediate(f),Date,console}));
 await tick();const e=event('click',button);listeners.click(e);assert(e.prevented&&e.stopped);for(let i=0;i<12;i++)await tick();
 const cancels=calls.filter(m=>m.command==='guard-cancel');
 if(changeDraft||noButton){assert.equal(clicks,0);assert.equal(cancels.length,1);assert.equal(cancels[0].grant_id,grant);}
 else if(apiError||action==='BLOCK'||action==='HOLD'){assert.equal(clicks,0);assert.equal(cancels.length,0);}
 else {assert.equal(clicks,1);assert.deepEqual(submitted,[action==='MASK'?'masked':'synthetic']);assert.equal(cancels.length,0);}
}
(async()=>{await scenario('ALLOW');await scenario('MASK');await scenario('BLOCK');await scenario('HOLD');await scenario('ALLOW',{changeDraft:true});await scenario('ALLOW',{noButton:true});await scenario('ALLOW',{apiError:true});console.log('PASS: 7 mock-DOM cases: ALLOW/MASK one submit, BLOCK/HOLD no submit, exact grant cancellation, API errors');})().catch(e=>{console.error(e);process.exitCode=1;});
