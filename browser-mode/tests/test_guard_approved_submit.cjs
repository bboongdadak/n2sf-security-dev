// The content script runs in a mocked DOM; no real ChatGPT is contacted.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const code=fs.readFileSync(path.join(__dirname,'../session-extension/guard.js'),'utf8');
const grant='a'.repeat(32),tick=()=>new Promise(r=>setImmediate(r));
async function scenario(action,{changeDraft=false,noButton=false,apiError=false,scopeDetail,followup=false,withFile=false}={}){
 const listeners={},calls=[];let clicks=0,submitted=[];
 const location={origin:'https://chatgpt.com',href:'https://chatgpt.com/'};
 const approved=withFile?'synthetic\n\n[첨부 폴더/예시.txt]\n'+(action==='MASK'?'public':'sample'):action==='MASK'?'masked':'synthetic';
 class Element {
   constructor(kind){this.kind=kind;this.style={};this.children=[];this.isConnected=true;}
   closest(s){return this.kind==='editor'&&s.includes('prompt-textarea')||this.kind==='send'&&s.includes('send-button')?this:null;}
   append(...els){this.children.push(...els);} attachShadow(){return this.shadow=new Element('shadow');}setAttribute(){}getAttribute(){return null;}
   getBoundingClientRect(){return {left:100,right:400,top:500,bottom:560,width:300,height:60};}getClientRects(){return [{}];}focus(){document.activeElement=this;}contains(el){return this===el;}remove(){this.isConnected=false;}
 }
 class Form extends Element{querySelector(){return editor;}}
 const editor=new Element('editor'),button=new Element('send'),form=new Form('form'),body=new Element('body');
 editor.innerText='synthetic';editor.isContentEditable=true;button.form=form;
 function event(type,target,extras={}){return {type,target,composedPath(){return [target]},preventDefault(){this.prevented=true},stopImmediatePropagation(){this.stopped=true},...extras};}
 button.click=()=>{clicks++;const c=event('click',button);listeners.click(c);assert(!c.prevented);const s=event('submit',form,{submitter:button});listeners.submit(s);assert(!s.prevented);submitted.push(editor.innerText);};
 const runtime={id:'demo',onMessage:{addListener(fn){listeners.message=fn;}},sendMessage:async m=>{
   calls.push(m);
   if(m.command==='guard-state')return {mode:'ON'};
   if(m.command==='guard-cancel')return {cancelled:true};
   if(m.command==='guard-bind')return {bound:true};
   if(scopeDetail)return {state:'done',action:'HOLD',reason_code:'pilot_chat_scope_unverified',scope_detail:scopeDetail,may_submit:false};
   if(apiError)return {error:'analysis_busy'};
   if(changeDraft)editor.innerText='changed';
   if(action==='BLOCK'||action==='HOLD')return {state:'done',action,reason_code:'test_reason',may_submit:false};
   return {state:'done',action,reason_code:'test_reason',may_submit:true,approved_prompt:approved,attachment_text:withFile,grant_id:grant,track_followups:followup};
 }};
 const document={body,documentElement:body,createElement:k=>new Element(k),querySelector:()=>editor,querySelectorAll:s=>s.includes('prompt-textarea')?[editor]:(noButton?[]:[button]),hidden:false,activeElement:editor,addEventListener(){},createRange:()=>({selectNodeContents(){}}),execCommand:(cmd,ui,text)=>{assert.equal(cmd,'insertText');editor.innerText=text;listeners.input(event('input',editor,{isTrusted:true}));return true;}};
 const window={innerWidth:1000,innerHeight:800,addEventListener:(n,f)=>listeners[n]=f,getSelection:()=>({removeAllRanges(){},addRange(){},toString(){return editor.innerText;}})};
 class FileReader{readAsDataURL(){this.result='data:text/plain;base64,c2FtcGxl';this.onload();}}
 if(withFile){
   let written='';
   document.execCommand=(command,ui,text)=>{
     written+=command==='insertLineBreak'?'\n':text;
     editor.innerText=written;
     listeners.input(event('input',editor,{isTrusted:true}));return true;
   };
 }
 vm.runInContext(code,vm.createContext({Element,FileReader,HTMLFormElement:Form,document,window,location,chrome:{runtime},setTimeout:f=>setImmediate(f),Date,console}));
 let ready=false;
 listeners.message({command:'guard-ready'},{id:'demo'},r=>{ready=r.ready;});
 assert.equal(ready,true);
 await tick();
 if(withFile){
   const ev=event('drop',editor,{isTrusted:true,dataTransfer:{types:['Files'],files:[{webkitRelativePath:'폴더/예시.txt',size:6}]}});
   listeners.drop(ev);assert(ev.prevented&&ev.stopped);
 }
 const e=event('click',button);listeners.click(e);assert(e.prevented&&e.stopped);
 await tick();
 if(followup)location.href+='c/22222222-2222-2222-2222-222222222222/';
 for(let i=0;i<12;i++)await tick();
 if(withFile){
   assert.equal(clicks,0);
   const start=calls.find(msg=>msg.command==='guard-start');
   assert.equal(start.prompt,'synthetic');
   assert.equal(start.attachments[0].path,'폴더/예시.txt');
   assert.equal(start.attachments[0].data,'c2FtcGxl');
   if(action==='MASK'||action==='ALLOW'){
     assert.equal(editor.innerText,approved);
     listeners.click(event('click',button));
     for(let i=0;i<6;i++)await tick();
     assert.equal(calls.filter(msg=>msg.command==='guard-start').length,1);
   }
 }
 if(followup){
   const binds=calls.filter(m=>m.command==='guard-bind');
   assert.equal(binds.length,1);assert.equal(binds[0].grant_id,grant);
 }
 if(scopeDetail){
   const [label,detail,link]=body.children[0].shadow.children[1].children;
   assert.equal(label.textContent,'HOLD');
   assert.ok(detail.textContent.endsWith(scopeDetail));
   assert.equal(editor.innerText,'synthetic');
   assert.equal(link.hidden,scopeDetail==='scope_binding_pending');
   assert.equal(link.href,'https://chatgpt.com/');
   assert.equal(link.target,'_blank');
 }
 const cancels=calls.filter(m=>m.command==='guard-cancel');
 if(changeDraft||noButton){assert.equal(clicks,0);assert.equal(cancels.length,1);assert.equal(cancels[0].grant_id,grant);}
 else if(apiError||action==='BLOCK'||action==='HOLD'){assert.equal(clicks,0);assert.equal(cancels.length,0);}
  else {
    assert.equal(clicks,1);assert.deepEqual(submitted,[approved]);assert.equal(cancels.length,0);
    assert.equal(body.children[0].isConnected,false,'a click is not a delivery receipt');
  }
}
(async()=>{
 await scenario('ALLOW');await scenario('MASK');await scenario('BLOCK');await scenario('HOLD');
 await scenario('ALLOW',{changeDraft:true});await scenario('ALLOW',{noButton:true});await scenario('ALLOW',{apiError:true});
 await scenario('ALLOW',{followup:true});
 for(const scopeDetail of ['scope_chat_unregistered','scope_binding_pending','scope_tab_unavailable'])await scenario('HOLD',{scopeDetail});
 for(const action of ['ALLOW','MASK','BLOCK','HOLD'])await scenario(action,{withFile:true});
 console.log('PASS: 15 mock-DOM cases including attachment text confirmation and no binary release');
})().catch(e=>{console.error(e);process.exitCode=1;});
