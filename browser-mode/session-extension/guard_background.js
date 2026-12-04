// UI calls use a separate temporary capability, never the proxy engine token.
async function guardMode() {
  const cfg=await current();
  if(cfg.levelOfControl==='controlled_by_this_extension'&&ownPAC(cfg.value,PAC))return 'ON';
  if(cfg.levelOfControl==='controllable_by_this_extension'&&['system','direct'].includes(cfg.value?.mode))return 'OFF';
  return 'UNKNOWN';
}
async function announceGuardMode() {
  try {const mode=await guardMode();for(const tab of await chrome.tabs.query({url:'https://chatgpt.com/*'}))if(tab.id!==undefined)chrome.tabs.sendMessage(tab.id,{command:'guard-mode',mode}).catch(()=>{});}catch{}
}
async function guardCall(body) {
  if(!body.cancel_grant&&await guardMode()!=='ON')throw Error('guard_not_on');
  const cfg=await fetch(chrome.runtime.getURL('ui-config.json'),{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('missing_config');return r.json();});
  if(!/^[a-f0-9]{64}$/.test(cfg.token))throw Error('invalid_config');
  const r=await fetch('http://127.0.0.1:28882/ui-preflight',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json','X-N2SF-UI-Token':cfg.token},body:JSON.stringify(body),signal:AbortSignal.timeout(8000)});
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
  const client=`${sender.tab.id}:${sender.documentId||'unknown'}`;
  try {
    const tab=await chrome.tabs.get(sender.tab.id);
    const url=new URL(tab.url);
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const path=url.pathname;
    const match=path.match(/^\/c\/([0-9a-f-]{36})$/i);
    const chat_id=url.origin!=='https://chatgpt.com'?'unsupported':path==='/'?'new':match&&uuid.test(match[1])?match[1]:'unsupported';
    const doc=sender.documentId||'';
    if(chat_id==='new'&&!uuid.test(doc)&&!(/^[0-9a-f]{32}$/i.test(doc)))return null;
    return {client,chat_id};
  }catch{return {client,chat_id:'unsupported'};}
}
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if(!['guard-state','guard-start','guard-poll','guard-cancel','guard-bind'].includes(message?.command)||!guardSender(sender))return false;
  (async()=>{try {
    if(message.command==='guard-state')reply({mode:await guardMode()});
    else if(message.command==='guard-start'&&typeof message.prompt==='string'&&message.prompt.length<=8192)reply(await guardCall({prompt:message.prompt,scope:await browserScope(sender)}));
    else if(message.command==='guard-poll'&&/^ui-[a-f0-9]{32}$/.test(message.job_id))reply(await guardCall({job_id:message.job_id}));
    else if(message.command==='guard-bind'&&/^[a-f0-9]{32}$/.test(message.grant_id))reply(await guardCall({bind_scope:await browserScope(sender),root_grant:message.grant_id}));
    else if(message.command==='guard-cancel'&&/^[a-f0-9]{32}$/.test(message.grant_id))reply(await guardCall({cancel_grant:message.grant_id}));
    else reply({error:'invalid_input'});
  }catch(e){const reason=['guard_not_on','missing_config','invalid_config','ui_auth_failed','ui_job_not_found','analysis_busy','ui_invalid_request','ui_body_too_large','ui_content_type','ui_http_failed'].includes(e?.message)?e.message:'guard_unavailable';reply({error:reason});}})();return true;
});
chrome.proxy.settings.onChange.addListener(announceGuardMode);
