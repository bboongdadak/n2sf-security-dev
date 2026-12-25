// UI calls use a separate temporary capability, never the proxy engine token.
async function guardMode() {
  return protectionActive() ? 'ON' : maintenanceActive() ? 'OFF' : 'UNKNOWN';
}
async function announceGuardMode() {
  try {const mode=await guardMode();for(const tab of await chrome.tabs.query({url:'https://chatgpt.com/*'}))if(tab.id!==undefined)chrome.tabs.sendMessage(tab.id,{command:'guard-mode',mode}).catch(()=>{});}catch{}
}
async function guardCall(body) {
  if(!protectionActive())throw Error('guard_not_on');
  const r=await fetch('http://127.0.0.1:28882/ui-preflight',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json','X-N2SF-UI-Token':token},body:JSON.stringify(body),signal:AbortSignal.timeout(8000)});
  if(!r.ok){
    const reason={401:'ui_auth_failed',404:'ui_job_not_found',429:'analysis_busy',400:'ui_invalid_request',413:'ui_body_too_large',415:'ui_content_type'}[r.status]||'ui_http_failed';
    throw Error(reason);
  }return r.json();
}
function guardSender(sender) {
  try {return sender.id===chrome.runtime.id&&sender.frameId===0&&!!sender.tab&&new URL(sender.url).origin==='https://chatgpt.com';}catch{return false;}
}
async function browserScope(sender) {
  // Read the current top-level tab URL, not a page-provided scope string.
  // Same document ID prevents registering a previously loaded chat in a new tab.
  const id=sender.tab.id, doc=sender.documentId;
  if(!Number.isInteger(id)||id<0)return {error:'scope_tab_unavailable'};
  if(!doc)return {error:'scope_document_missing'};
  const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if(typeof doc!=='string'||(!uuid.test(doc)&&!/^[0-9a-f]{32}$/i.test(doc)))return {error:'scope_document_invalid'};
  const client=id+':'+doc;
  // A tab URL can be empty during navigation. Retry only the lookup, never the prompt.
  for(let attempt=0;attempt<2;attempt++){
    if(attempt)await new Promise(resolve=>setTimeout(resolve,150));
    let url;
    try {
      const tab=await chrome.tabs.get(id);
      if(!tab.url||tab.pendingUrl)continue;
      url=new URL(tab.url);
    }catch{continue;}
    if(url.origin!=='https://chatgpt.com')return {error:'scope_route_unsupported'};
    if(url.pathname==='/')return {client,chat_id:'new'};
    const match=url.pathname.match(/^\/c\/([0-9a-f-]{36})\/?$/i);
    if(match&&uuid.test(match[1]))return {client,chat_id:match[1]};
    if(!/^\/c\/local-chatgpt(?:%3a|:)/i.test(url.pathname))return {error:'scope_route_unsupported'};
    if(attempt)return {error:'scope_binding_pending'};
  }
  return {error:'scope_tab_unavailable'};
}
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if(!['guard-state','guard-start','guard-poll','guard-cancel-review','guard-confirm-review','guard-cancel','guard-bind'].includes(message?.command)||!guardSender(sender))return false;
  (async()=>{try {
    if(message.command==='guard-state')reply({mode:await guardMode(),reviewProtocol:1});
    else if(message.command==='guard-start'&&typeof message.prompt==='string'&&message.prompt.length<=65536){
      const scope=await browserScope(sender);
      const body={prompt:message.prompt};
      if(message.attachments)body.attachments=message.attachments;
      if(message.attachment_error)body.attachment_error=true;
      if(scope.error){
        await guardCall({...body,scope_error:scope.error});
        return reply({state:'done',action:'HOLD',reason_code:'pilot_chat_scope_unverified',scope_detail:scope.error,may_submit:false});
      }
      reply(await guardCall({...body,scope}));
    }
    else if(['guard-poll','guard-cancel-review','guard-confirm-review'].includes(message.command)&&
            typeof message.job_id==='string'&&/^ui-[a-f0-9]{32}$/.test(message.job_id)){
      if(message.command==='guard-confirm-review'){
        const scope=await browserScope(sender);
        if(scope.error){
          await guardCall({cancel_review:message.job_id});
          return reply({state:'done',action:'HOLD',reason_code:'review_context_changed',may_submit:false});
        }
        return reply(await guardCall({confirm_review:message.job_id,scope}));
      }
      reply(await guardCall(message.command==='guard-poll'?{job_id:message.job_id}:{cancel_review:message.job_id}));
    }
    else if(message.command==='guard-bind'&&/^[a-f0-9]{32}$/.test(message.grant_id)){
      const scope=await browserScope(sender);
      if(scope.error||scope.chat_id==='new')return reply({bound:false});
      reply(await guardCall({bind_scope:scope,root_grant:message.grant_id}));
    }
    else if(message.command==='guard-cancel'&&/^[a-f0-9]{32}$/.test(message.grant_id))reply(await guardCall({cancel_grant:message.grant_id}));
    else reply({error:'invalid_input'});
  }catch(e){const reason=['guard_not_on','missing_config','invalid_config','ui_auth_failed','ui_job_not_found','analysis_busy','ui_invalid_request','ui_body_too_large','ui_content_type','ui_http_failed'].includes(e?.message)?e.message:'guard_unavailable';reply({error:reason});}})();return true;
});
