// The content script runs in a mocked DOM; no real ChatGPT is contacted.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),path=require('node:path');
const code=fs.readFileSync(path.join(__dirname,'../session-extension/guard.js'),'utf8');
const grant='a'.repeat(32),tick=()=>new Promise(r=>setImmediate(r));
async function scenario(action,{changeDraft=false,buttonState,apiError=false,scopeDetail,followup=false,withFile=false,removed=false,review}={}){
 const listeners={},calls=[];let clicks=0,submitted=[];
 const job='ui-'+'b'.repeat(32);
 const request='11223344-1122-1122-1122-112233445566';
 let polls=0;
 const location={origin:'https://chatgpt.com',href:'https://chatgpt.com/'};
 const reason=review|| (withFile&&action==='HOLD'?'image_text_missing':'test_reason');
 const approved=removed?'synthetic':withFile?'synthetic\n\n[첨부 폴더/예시.txt]\n'+(action==='MASK'?'public':'sample'):action==='MASK'?'masked':'synthetic';
 class Element {
   constructor(kind){this.kind=kind;this.style={};this.children=[];this.isConnected=true;}
   closest(s){
     if(s==='form')return this.form||null;
     if(s==='[aria-disabled="true"]'&&this.ariaDisabled)return this;
     return this.kind==='editor'&&s.includes('prompt-textarea')||this.kind==='send'&&s.includes('send-button')?this:null;
   }
   append(...els){this.children.push(...els);} attachShadow(){return this.shadow=new Element('shadow');}
   setAttribute(name,value){this[name]=value;}
   hasAttribute(name){return Object.hasOwn(this,name);}
   showModal(){assert.equal(this.kind,'dialog');this.open=true;}
   close(){this.open=false;this.onclose();}
   getAttribute(){return null;}
   getBoundingClientRect(){return {left:100,right:400,top:500,bottom:560,width:300,height:60};}getClientRects(){return [{}];}focus(){document.activeElement=this;}contains(el){return this===el;}remove(){this.isConnected=false;}
 }
 class Form extends Element{querySelector(){return editor;}}
 const editor=new Element('editor'),button=new Element('send'),form=new Form('form'),body=new Element('body');
 editor.innerText='synthetic';editor.isContentEditable=true;button.form=form;editor.form=form;
 let controls=[button];
 if(buttonState==='missing')controls=[];
 if(buttonState==='otherFormOnly')editor.form=null;
 if(buttonState==='ambiguous'||buttonState==='foreign'){
   controls.push(Object.assign(new Element('send'),{form:buttonState==='foreign'?new Form('form'):form}));
 }
 if(buttonState==='disabled'||buttonState==='delayed')button.disabled=true;
 if(buttonState==='ariaDisabled')button.ariaDisabled=true;
 function event(type,target,extras={}){return {type,target,composedPath(){return [target]},preventDefault(){this.prevented=true},stopImmediatePropagation(){this.stopped=true},...extras};}
 button.click=()=>{clicks++;const c=event('click',button);listeners.click(c);assert(!c.prevented);const s=event('submit',form,{submitter:button});listeners.submit(s);assert(!s.prevented);submitted.push(editor.innerText);};
 const runtime={id:'demo',onMessage:{addListener(fn){listeners.message=fn;}},sendMessage:async m=>{
   calls.push(m);
   if(m.command==='guard-state')return review==='legacy_worker'?{mode:'ON'}:{mode:'ON',reviewProtocol:1};
   if(m.command==='guard-cancel')return {cancelled:true};
   if(m.command==='guard-cancel-review')return {cancelled:true};
   if(m.command==='guard-bind')return {bound:true};
   if(scopeDetail)return {state:'done',action:'HOLD',reason_code:'pilot_chat_scope_unverified',scope_detail:scopeDetail,may_submit:false};
   if(apiError)return {error:'analysis_busy'};
   if(review){
     if(m.command==='guard-start')return {state:'pending',job_id:job};
     assert.equal(m.job_id,job);
     if(m.command==='guard-confirm-review'){
       if(['lost_retry','lost_consumed','lost_changed'].includes(review) &&
          calls.filter(x=>x.command==='guard-confirm-review').length===1)return undefined;
       if(review==='context_changed'||review==='expired')return {state:'done',action:'HOLD',reason_code:'review_'+review,may_submit:false};
       if(review==='draft_mutation')editor.innerText='edited while confirming';
       return {state:'done',action:'ALLOW',reason_code:'admin_approved',may_submit:true,admin_approved:true,
         approved_prompt:review==='bad_body'?'different':approved,grant_id:grant,request_id:review==='bad_id'?'other':request};
     }
     assert.equal(m.command,'guard-poll');
     if(polls===2 && review==='lost_consumed')return {state:'done',action:'HOLD',may_submit:false,reason_code:'review_context_changed'};
     if(polls===2 && review==='lost_changed')return {state:'done',action:'ALLOW',job_id:job,request_id:'other',
       admin_approved:true,confirmation_required:true,may_submit:false,approved_prompt:approved,expires_at:expiry};
     if(++polls===1)return {state:'review',job_id:job,request_id:request,expires_at:new Date(Date.now()+(review==='review_expired'?-100:300000)).toISOString()};
     if(action==='ALLOW')return {state:'done',action,job_id:job,request_id:request,expires_at:expiry,
       reason_code:'admin_approved',may_submit:false,admin_approved:true,confirmation_required:true,approved_prompt:approved,attachment_text:withFile};
   }
   if(changeDraft)editor.innerText='changed';
   if(buttonState==='disappeared')controls=[];
   if(buttonState==='rendering'||buttonState==='changedWhileWaiting')button.disabled=true;
   if(action==='BLOCK'||action==='HOLD')return {state:'done',action,reason_code:reason,may_submit:false};
   return {state:'done',action,reason_code:'test_reason',may_submit:true,admin_approved:!!review,approved_prompt:approved,attachment_text:withFile,grant_id:grant,track_followups:followup};
 }};
 const document={body,documentElement:body,createElement:k=>new Element(k),createElementNS:(_,k)=>new Element(k),querySelector:()=>editor,querySelectorAll:s=>s.includes('prompt-textarea')?[editor]:controls,hidden:false,activeElement:editor,addEventListener(){},createRange:()=>({selectNodeContents(){}}),execCommand:(cmd,ui,text)=>{assert.equal(cmd,'insertText');editor.innerText=text;listeners.input(event('input',editor,{isTrusted:true}));return true;}};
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
 const navigator={userActivation:{isActive:true}};
 class MutationObserver {
   constructor(fn){listeners.mutation=fn;}
   observe(){}
 }
 let expire;
 const expiry=new Date(Date.now()+45000).toISOString();
 const timer=(f,ms)=>ms>10000?expire=f:setImmediate(f);
 vm.runInContext(code,vm.createContext({Element,FileReader,HTMLFormElement:Form,document,window,navigator,location,chrome:{runtime},setTimeout:timer,Date,console,
   MutationObserver:review==='allow_switch'?MutationObserver:undefined}));
 let ready=false;
 listeners.message({command:'guard-ready'},{id:'demo'},r=>{ready=r.ready;});
 assert.equal(ready,true);
 await tick();
 if(withFile){
   if(removed){
     // The empty home page can show a voice button before a composer is identifiable.
     const query=document.querySelectorAll;
     let candidates=[];
     document.querySelectorAll=s=>s.includes('prompt-textarea')?candidates:query(s);
     Element.prototype.click=function(){
       assert.equal(this.kind,'input');
       this.files=[{name:'예시.hwpx',size:6}];
       this.onchange({isTrusted:true});
     };
     const ev=event('n2sf:attachment-picker',window);
     listeners[ev.type](ev);assert(ev.stopped&&!ev.prevented);
     assert(!body.children.some(el=>el.shadow?.children[1]?.kind==='dialog'),'file selection must not raise a HOLD on the home page');
     for(const reason of ['editor_not_found','editor_ambiguous']){
       const attempt=event('click',button);listeners.click(attempt);
       assert(attempt.prevented&&attempt.stopped);
       const dialog=body.children.at(-1).shadow.children[1];
       assert.equal(dialog.children[2].children[1].textContent,reason);
       dialog.close();
       candidates=[editor,Object.assign(new Element('editor'),{isContentEditable:true})];
     }
     document.querySelectorAll=query;
   }else{
     const ev=event('drop',editor,{isTrusted:true,dataTransfer:{types:['Files'],files:[{name:'예시.txt',webkitRelativePath:'폴더/예시.txt',size:6}]}});
     listeners.drop(ev);assert(ev.prevented&&ev.stopped);
   }
   assert(!calls.some(msg=>msg.command==='guard-start'));
 }
 const e=buttonState?event('keydown',editor,{key:'Enter',isTrusted:true}):event('click',button);
 listeners[e.type](e);assert(e.prevented&&e.stopped);
 await tick();
 if(buttonState==='delayed')assert(!calls.some(m=>m.command==='guard-start'));
 if(buttonState==='changedWhileWaiting')editor.innerText='changed';
 if(['delayed','rendering','changedWhileWaiting'].includes(buttonState))button.disabled=false;
 if(review==='legacy_worker'){
   assert.equal(clicks,0);
   assert(!calls.some(x=>x.command==='guard-start'||x.command==='guard-confirm-review'));
   const dialog=body.children.at(-1).shadow.children[1];
   assert.equal(dialog.children[2].children[1].textContent,'extension_update_required');
   assert.match(dialog.children[1].textContent,/chrome:\/\/extensions/);
   return;
 }
 if(review){
   await tick();
   if(review!=='review_expired'){
     const wait=body.children.at(-1).shadow.children[1];
     assert.equal(wait.children[0].children[0].textContent,'관리자 승인 대기');
     const cancel=wait.children.at(-1);
     assert.equal(cancel.textContent,'요청 취소');
     if(review==='review_cancelled')cancel.onclick();
     if(review==='review_context_changed')editor.innerText='changed';
     if(review==='allow_hidden')document.hidden=true;
   }
 }
 if(followup)location.href+='c/22222222-2222-2222-2222-222222222222/';
 for(let i=0;i<12;i++)await tick();
 if(review){
   assert.equal(clicks,0);
   const cancelled=calls.filter(m=>m.command==='guard-cancel-review');
   if(action==='HOLD'){
     assert.equal(cancelled.length,1);assert.equal(cancelled[0].job_id,job);
     assert.equal(polls,1);
   }else {
     assert.equal(polls,2);assert.equal(cancelled.length,0);
   }
   if(action==='ALLOW'){
     const confirmation=body.children.at(-1).shadow.children[1];
     assert.equal(confirmation.children[0].children[0].textContent,'관리자 승인 완료');
     assert.match(confirmation.children[1].textContent,/45초/);
     document.hidden=false;
     listeners.click(event('click',button));
     await tick();assert.equal(clicks,0,'programmatic clicks must not confirm a review');
     assert.equal(calls.filter(m=>m.command==='guard-confirm-review').length,0);
     if(['allow_timeout','allow_edited','allow_cancel','allow_navigate','allow_switch'].includes(review)){
       if(review==='allow_timeout')expire();
       if(review==='allow_edited'){editor.innerText='other text';listeners.input(event('input',editor,{isTrusted:true}));}
       if(review==='allow_cancel')confirmation.children.at(-1).onclick();
       if(review==='allow_navigate')listeners.pagehide();
       if(review==='allow_switch'){location.href+='c/other';listeners.mutation();}
       await tick();
       assert.equal(clicks,0);
       assert.equal(calls.filter(m=>m.command==='guard-cancel-review'&&m.job_id===job).length,1);
       assert.equal(calls.filter(m=>m.command==='guard-confirm-review').length,0);
       return;
     }
     if(review==='button_not_ready'){
       button.disabled=true;
       listeners.keydown(event('keydown',editor,{key:'Enter',isTrusted:true}));
       for(let i=0;i<12;i++)await tick();
       assert(!calls.some(m=>m.command==='guard-confirm-review'||m.command==='guard-cancel-review'));
       button.disabled=false;
     }
     if(!withFile){
       listeners.click(event('click',button,{isTrusted:true}));
       await tick();
       if(review.startsWith('lost_')){
         assert.equal(clicks,0);
         assert.equal(calls.filter(x=>x.command==='guard-confirm-review').length,1);
         const panel=body.children.at(-1).shadow.children[1];
         if(review!=='lost_retry'){
           assert.equal(panel.children[2].children[1].textContent,'review_no_response');
           assert.equal(calls.filter(x=>x.command==='guard-cancel-review').length,1);
           return;
         }
         assert.match(panel.children[1].textContent,/승인은 유효합니다/);
         assert(!calls.some(x=>x.command==='guard-cancel-review'));
         listeners.click(event('click',button,{isTrusted:true}));
         await tick();
         assert.equal(calls.filter(x=>x.command==='guard-start').length,1);
       }
       if(['bad_body','bad_id','draft_mutation','context_changed','expired'].includes(review)){
         assert.equal(clicks,0);
         const panel=body.children.at(-1).shadow.children[1].children[2];
         const issue=review==='draft_mutation'?'draft_changed':review.startsWith('bad_')?'bad_approval':'review_'+review;
         assert.equal(panel.children[1].textContent,issue);
         assert.equal(calls.filter(m=>m.command==='guard-cancel'&&m.grant_id===grant).length,issue.startsWith('review_')?0:1);
         return;
       }
     }
   }
 }
 if(withFile){
   assert.equal(clicks,0);
   const start=calls.find(msg=>msg.command==='guard-start');
   assert.equal(start.prompt,'synthetic');
   assert.equal(start.attachments[0].path,removed?'예시.hwpx':'폴더/예시.txt');
   assert.equal(start.attachments[0].data,'c2FtcGxl');
   if(action==='MASK'||action==='ALLOW'){
     assert.equal(editor.innerText,approved);
     if(removed){
       assert.match(body.children.at(-1).shadow.children[1].children[1].textContent,/질문만 남았습니다/);
     }
     listeners.click(event('click',button,{isTrusted:true}));
     for(let i=0;i<6;i++)await tick();
     assert.equal(calls.filter(msg=>msg.command==='guard-start').length,1);
   }
 }
 if(followup){
   const binds=calls.filter(m=>m.command==='guard-bind');
   assert.equal(binds.length,1);assert.equal(binds[0].grant_id,grant);
 }
 assert.equal(calls.filter(m=>m.command==='guard-confirm-review').length,review==='lost_retry'?2:review&&action==='ALLOW'?1:0);
 const beforeStart={missing:'send_button_missing',otherFormOnly:'send_button_missing',disabled:'send_button_disabled',ariaDisabled:'send_button_disabled',ambiguous:'send_button_ambiguous'}[buttonState];
 const afterStart={disappeared:'send_button_missing',changedWhileWaiting:'replacement_mismatch'}[buttonState];
 if(apiError||action==='BLOCK'||action==='HOLD'||beforeStart||afterStart||changeDraft){
   const dialog=body.children.at(-1).shadow.children[1];
   assert.equal(dialog.kind,'dialog');
   assert.equal(dialog.open,true);
   assert.equal(dialog['data-action'],action==='BLOCK'?'BLOCK':'HOLD');
   const [header,detail,panel]=dialog.children;
   assert.equal(header.children.at(-1).textContent,action==='BLOCK'?'전송 차단':'전송 보류');
   const code=scopeDetail||beforeStart||afterStart||(apiError?'analysis_busy':changeDraft?'draft_changed':reason);
   assert.equal(panel.children[1].textContent,code);
   if(code==='image_text_missing')assert.match(detail.textContent,/이미지에서 글자를 읽지 못했습니다/);
   assert.ok(!detail.textContent.includes(code));
   if(scopeDetail){
     assert.doesNotMatch(detail.textContent,/그대로 남아/);
     assert.equal(editor.innerText,'synthetic');
     const link=dialog.children.find(el=>el.kind==='a');
     if(scopeDetail==='scope_binding_pending')assert.equal(link,undefined);
     else {
       assert.equal(link.href,'https://chatgpt.com/');
       assert.equal(link.target,'_blank');
     }
   }
 }
 const cancels=calls.filter(m=>m.command==='guard-cancel');
 if(beforeStart){assert.equal(clicks,0);assert.equal(cancels.length,0);assert(!calls.some(m=>m.command==='guard-start'));}
 else if(changeDraft||afterStart){assert.equal(clicks,0);assert.equal(cancels.length,1);assert.equal(cancels[0].grant_id,grant);}
 else if(apiError||action==='BLOCK'||action==='HOLD'){assert.equal(clicks,0);assert.equal(cancels.length,0);}
  else {
    assert.equal(clicks,1);assert.deepEqual(submitted,[approved]);assert.equal(cancels.length,0);
    assert.equal(body.children.at(-1).isConnected,false,'a click is not a delivery receipt');
  }
}
(async()=>{
 await scenario('ALLOW');await scenario('MASK');await scenario('BLOCK');await scenario('HOLD');
 await scenario('ALLOW',{changeDraft:true});await scenario('ALLOW',{apiError:true});
 for(const buttonState of ['missing','otherFormOnly','disabled','ariaDisabled','ambiguous','foreign','delayed','disappeared','rendering','changedWhileWaiting']){
   await scenario('ALLOW',{buttonState});
 }
 await scenario('ALLOW',{review:'button_not_ready'});
 await scenario('ALLOW',{followup:true});
 for(const scopeDetail of ['scope_chat_unregistered','scope_binding_pending','scope_tab_unavailable'])await scenario('HOLD',{scopeDetail});
 for(const action of ['ALLOW','MASK','BLOCK','HOLD'])await scenario(action,{withFile:true});
 await scenario('MASK',{withFile:true,removed:true});
 for(const review of ['approved','allow_hidden','allow_timeout','allow_edited','allow_cancel','allow_navigate','allow_switch',
                      'bad_body','bad_id','draft_mutation','context_changed','expired','legacy_worker',
                      'lost_retry','lost_consumed','lost_changed'])await scenario('ALLOW',{review});
 await scenario('ALLOW',{review:'approved',withFile:true});
 await scenario('ALLOW',{review:'allow_edited',withFile:true});
 await scenario('BLOCK',{review:'admin_rejected'});
 for(const review of ['review_cancelled','review_expired','review_context_changed'])await scenario('HOLD',{review});
 console.log('PASS: send readiness, approval, attachment confirmation, stale workers and lost replies');
})().catch(e=>{console.error(e);process.exitCode=1;});
