// UI convenience guard; proxy is the enforcement boundary. Only explicitly approved synthetic trials may resume submission.
(() => {
  'use strict';
  const EDITOR = '#prompt-textarea,[data-testid="prompt-textarea"],[role="textbox"][contenteditable="true"]';
  const SEND = 'button[data-testid="send-button"],button[data-testid="composer-submit-button"],button[type="submit"][aria-label="보내기"]';
  let mode = 'UNKNOWN', busy = false;
  let permit = null;
  let pendingMask = null, scopeWatch = 0;
  let host, box, label, detail;
  // Banner layout only. Do not change submit/inspection decisions.
  function positionBanner() {
    if (!host?.isConnected) return;
    const vw = window.innerWidth, vh = window.innerHeight;
    const gap = 16;
    const r = editor()?.getBoundingClientRect();
    const b = host.getBoundingClientRect();
    const w = b.width, h = b.height;
    const clamp = (v, lo, hi) => Math.min(Math.max(v, lo), Math.max(lo, hi));
    const anchored = r && r.width > 0 && r.height > 0;
    const center = anchored ? (r.left + r.right) / 2 : vw / 2;
    const left = clamp(center - w / 2, gap, vw - w - gap);
    // Prefer above the editor, with a gap; use below when space is limited.
    let top = anchored ? r.top - h - 24 : 76;
    if (anchored && top < gap) top = r.bottom + 24 <= vh - h - gap ? r.bottom + 24 : 76;
    host.style.left = `${left}px`;
    host.style.top = `${clamp(top, gap, vh - h - gap)}px`;
  }
  window.addEventListener('resize', positionBanner);
  window.addEventListener('scroll', positionBanner, true);
  function banner(title, message) {
    if (!host?.isConnected) {
      host = document.createElement('div');
      const root = host.attachShadow({mode:'closed'});
      const style = document.createElement('style');
      style.textContent = ':host{all:initial;position:fixed;z-index:2147483647;left:50%;top:76px;width:min(400px,calc(100vw - 32px));font:14px system-ui,sans-serif;color:#222}section{box-sizing:border-box;background:#fff;border:1px solid #d5d7da;border-radius:12px;box-shadow:0 6px 20px #0002;padding:16px;max-height:calc(100vh - 32px);overflow:auto}strong{display:block;margin-bottom:8px;font-size:16px}strong[data-state="BLOCK"]{color:#b42318}strong[data-state="HOLD"]{color:#946200}p{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5;margin:0 0 12px}button{font:inherit;border:1px solid #d5d7da;border-radius:6px;background:white;padding:5px 12px;cursor:pointer;color:inherit}@media(prefers-color-scheme:dark){:host{color:#f1f1f1}section{background:#242424;border-color:#505050}button{background:#303030;border-color:#555}strong[data-state="BLOCK"]{color:#ff9999}strong[data-state="HOLD"]{color:#ffd180}}';
      box = document.createElement('section');box.setAttribute('role','status');box.setAttribute('aria-live','polite');
      label = document.createElement('strong');detail = document.createElement('p');
      const close = document.createElement('button');close.textContent='닫기';close.onclick=()=>host.remove();
      box.append(label,detail,close);root.append(style,box);(document.body||document.documentElement).append(host);
    }
    label.textContent=title;detail.textContent=message;
    label.setAttribute('data-state', title);
    positionBanner();
  }
  async function call(command, extra={}) { const r=await chrome.runtime.sendMessage({command,...extra});if(!r||r.error)throw Error(r?.error||'local_check_failed');return r; }
  function discardMask() {
    const pending=pendingMask;pendingMask=null;
    if(pending)call('guard-cancel',{grant_id:pending.result.grant_id}).catch(()=>{});
  }
  function setMode(next) {mode=next;if(mode!=='ON'){scopeWatch++;discardMask();}}
  async function refresh() {try {setMode((await call('guard-state')).mode);} catch {setMode('UNKNOWN');}}
  chrome.runtime.onMessage.addListener((msg,sender)=>{if(sender.id===chrome.runtime.id && msg?.command==='guard-mode' && ['ON','OFF','UNKNOWN'].includes(msg.mode))setMode(msg.mode);});
  refresh();
  // Reconcile lifecycle changes (e.g. page restoration). OFF is transparent after readback.
  window.addEventListener('focus',refresh);document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
  function editorCandidates() {
    return [...document.querySelectorAll(EDITOR)].filter(el =>
      el.isConnected && el.getClientRects().length > 0 &&
      (typeof el.value === 'string' || el.isContentEditable));
  }
  function editor() {
    const candidates=editorCandidates();
    return candidates.length===1 ? candidates[0] : null;
  }
  function isComposerTarget(el) {return el instanceof Element && !!el.closest(EDITOR);}
  function sendClick(e) {return e.composedPath().some(el=>el instanceof Element && !!el.closest(SEND));}
  function relevant(e) {
    if(e.type==='keydown')return e.key==='Enter'&&!e.shiftKey&&!e.altKey&&!e.ctrlKey&&!e.metaKey&&!e.isComposing&&e.keyCode!==229&&isComposerTarget(e.target);
    if(e.type==='click')return sendClick(e);
    if(e.type==='submit')return e.target instanceof HTMLFormElement && !!e.target.querySelector(EDITOR);
    return false;
  }
  // Capture native editing before a framework can replace its editor node.
  // Never read clipboard contents or event data. Exact final text is still mandatory.
  function observeNativeEdit(e) {
    const p=pendingMask;
    if(!p || !e.isTrusted || location.href!==p.href || Date.now()>=p.expires) return;
    const nodes=e.composedPath();
    const target=nodes.find(el=>el instanceof Element && el.closest(EDITOR));
    if(target) {p.edited=true;if(e.type==='input')p.nativeInput=true;}
  }
  for(const type of ['paste','beforeinput','input']) window.addEventListener(type,observeNativeEdit,true);
  function watchNewChat(startHref, rootGrant) {
    // After a released synthetic root submission, register the first canonical
    // conversation URL observed in this same top-level document. Never collect
    // cookies, messages or auth data; the background derives the scope itself.
    const root=/^https:\/\/chatgpt\.com\/(?:[?#].*)?$/;
    const local=/^https:\/\/chatgpt\.com\/c\/local-chatgpt(?:%3a|:)/i;
    const canonical=/^https:\/\/chatgpt\.com\/c\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:[?#].*)?$/i;
    if(!root.test(startHref))return;
    const watch=++scopeWatch, deadline=Date.now()+90000;
    async function probe(){
      if(watch!==scopeWatch||mode!=='ON'||Date.now()>=deadline)return;
      const href=location.href;
      if(canonical.test(href)){
        try {if((await call('guard-bind',{grant_id:rootGrant})).bound===true)return;}catch{}
      }else if(!root.test(href)&&!local.test(href))return;
      if(watch===scopeWatch)setTimeout(probe,750);
    }
    probe();
  }
  async function nativeMask(ed, original, approved, pending) {
    // No clipboard access or synthetic input events; use the browser's native
    // editing command and require a trusted input event plus stable exact text.
    // The final network-body grant is still mandatory: a DOM read is not proof
    // of the framework's internal state.
    const text=el=>typeof el?.value==='string'?el.value:el?.innerText;
    if(document.hidden || editor()!==ed || text(ed)!==original || !ed.isConnected) return false;
    try {
      ed.focus();
      if(document.activeElement!==ed && !ed.contains?.(document.activeElement))return false;
      if(editor()!==ed || text(ed)!==original || location.href!==pending.href)return false;
      if(typeof ed.value==='string') {ed.select();if(ed.selectionStart!==0||ed.selectionEnd!==original.length)return false;}
      else {
        const selection=window.getSelection(); if(!selection)return false;
        const range=document.createRange();range.selectNodeContents(ed);
        selection.removeAllRanges();selection.addRange(range);
        if(selection.toString()!==original)return false;
      }
      if(!document.execCommand('insertText',false,approved))return false;
      // Give native editor listeners and asynchronous DOM reconciliation time.
      for(let i=0;i<3;i++) {
        await new Promise(resolve=>setTimeout(resolve,50));
        if(pendingMask!==pending || mode!=='ON'||location.href!==pending.href||document.hidden||Date.now()>=pending.expires)return false;
      }
      const current=editor();
      return pending.nativeInput===true && text(current)===approved && (document.activeElement===current||current?.contains?.(document.activeElement));
    } catch {return false;}
  }
  async function inspect() {
    if(busy)return;
    busy=true;
    let grantId=null, submitted=false;
    const startHref=location.href;
    try {
      const candidates=editorCandidates();
      if(candidates.length!==1) {discardMask();banner('HOLD',candidates.length===0?'editor_not_found\n입력창을 찾지 못했습니다. 전송하지 않았습니다.':'editor_ambiguous\n입력창 후보가 여러 개입니다. 전송하지 않았습니다.');return;}
      let ed=candidates[0]; const prompt=typeof ed.value==='string'?ed.value:ed.innerText;
      if(typeof prompt!=='string'||!prompt.trim()) {banner('HOLD','editor_empty\n입력 내용이 비어 있습니다. 전송하지 않았습니다.');return;}
      if(prompt.length>8192) {banner('HOLD','editor_too_long\n입력 길이 제한을 초과했습니다. 전송하지 않았습니다.');return;}
      let r, confirmedMask=false, confirmation=null;
      if(pendingMask) {
        const pending=pendingMask;
        if(Date.now()>=pending.expires || location.href!==pending.href) {
          const reason=Date.now()>=pending.expires?'mask_confirmation_timeout':'mask_confirmation_navigation_changed';
          discardMask();banner('HOLD',`${reason}\n원문으로 다시 검사를 시작해 주세요. 전송하지 않았습니다.`);return;
        }
        if(prompt!==pending.result.approved_prompt) {
          const expected=pending.result.approved_prompt;
          const hint=prompt.trim()===expected.trim()?' (앞뒤 공백 또는 줄바꿈 차이)':'';
          banner('HOLD',`replacement_mismatch${hint}\n현재 ${prompt.length}자 / 승인된 문장 ${expected.length}자. 전송하지 않았습니다.\n아래 마스킹본으로 입력창 전체를 교체하세요.\n\n${expected}`);return;
        }
        if(!pending.edited) {
          banner('HOLD','mask_edit_not_observed\n실제 입력 변경 이벤트를 확인하지 못했습니다. 전송하지 않았습니다. 입력창 전체를 선택하고 직접 붙여넣어 주세요.\n\n'+pending.result.approved_prompt);return;
        }
        pendingMask=null;r=pending.result;confirmedMask=true;confirmation=pending;
      } else {
        banner('검사 중','로컬 보안 엔진이 분석 중입니다. ChatGPT로 제출하지 않았습니다.');
        r=await call('guard-start',{prompt});
        const job=r.job_id;
        const deadline=Date.now()+210000;
        while(r.state==='pending'&&Date.now()<deadline) {
          await new Promise(resolve=>setTimeout(resolve,1000));
          r=await call('guard-poll',{job_id:job});
        }
      }
      if(r.state==='done' && r.may_submit===true && ['ALLOW','MASK'].includes(r.action)) {
        if(!/^[a-f0-9]{32}$/.test(r.grant_id||''))throw Error('bad_approval');
        grantId=r.grant_id;
        const approved=r.approved_prompt;
        if(location.origin!=='https://chatgpt.com'||mode!=='ON'||(await call('guard-state')).mode!=='ON'||mode!=='ON')throw Error('mode_changed');
        if(location.href!==startHref)throw Error('draft_changed');
        const text=el=>typeof el?.value==='string'?el.value:el?.innerText;
        if(editor()!==ed||!ed.isConnected||text(ed)!==prompt)throw Error('draft_changed');
        if(typeof approved!=='string'||!approved.trim()||approved.length>8192||
           (r.action==='ALLOW'&&approved!==prompt)||(r.action==='MASK'&&(confirmedMask?approved!==prompt:approved===prompt)))throw Error('bad_approval');
        if(r.action==='MASK'&&!confirmedMask) {
          const pending={result:r,href:location.href,edited:false,nativeInput:false,expires:Date.now()+45000};
          pendingMask=pending;
          if(await nativeMask(ed,prompt,approved,pending)) {
            if((await call('guard-state')).mode!=='ON'||mode!=='ON'||pendingMask!==pending)throw Error('mode_changed');
            ed=editor();confirmedMask=true;confirmation=pending;pendingMask=null;
          } else {
            if(pendingMask!==pending || mode!=='ON' || location.href!==pending.href || Date.now()>=pending.expires) {discardMask();throw Error('draft_changed');}
            // Do not submit on DOM-only edits. Manual confirmation remains available.
            pending.edited=false;
            banner('MASK','자동 마스킹 편집을 확인하지 못했습니다. 아래 마스킹본으로 입력창 전체를 직접 교체하고 다시 보내기를 누르세요. 아직 제출하지 않았습니다.\n\n'+approved);
            return;
          }
        }
        if(confirmation && Date.now()>=confirmation.expires)throw Error('mask_confirmation_timeout');
        if(confirmation && location.href!==confirmation.href)throw Error('mask_confirmation_navigation_changed');
        if(!ed||editor()!==ed||text(ed)!==approved||location.href!==startHref)throw Error('replacement_mismatch');
        const buttons=[...document.querySelectorAll(SEND)].filter(b=>b.getClientRects().length&&!b.disabled&&b.getAttribute('aria-disabled')!=='true');
        if(buttons.length!==1)throw Error('send_button_unverified');
        const button=buttons[0];const form=button.form||ed.closest('form');
        permit={button,form,text:approved,click:false,submit:false};
        try {button.click();submitted=permit.click;if(!submitted)throw Error('send_button_unverified');} finally {permit=null;}
        if(r.track_followups===true)watchNewChat(startHref,r.grant_id);
        banner(r.action,confirmedMask?'마스킹본 제출을 재개했습니다. 실제 전달 및 응답은 프록시 로그로 확인하세요.':'승인된 제출 요청을 재개했습니다. 실제 전달 및 응답은 프록시 로그로 확인하세요.');return;
      }
      if(r.state!=='done'||r.may_submit!==false)throw Error('invalid_result');
      const action=['BLOCK','HOLD','ALLOW','MASK'].includes(r.action)?r.action:'HOLD';
      const reason=/^[a-zA-Z0-9_.-]{1,80}$/.test(r.reason_code)?r.reason_code:'ui_analysis_unavailable';
      if(action==='ALLOW'||action==='MASK')banner('HOLD',`분석 판정: ${action} (${reason})\n현재 실제 ChatGPT 전송 형식 검증이 완료되지 않아 제출하지 않았습니다.`);
      else banner(action,`${reason}\nChatGPT 제출을 중단했습니다. 입력창에서 내용을 수정할 수 있습니다.`);
    } catch(e) {
      if(grantId&&!submitted) {
        if(pendingMask?.result.grant_id===grantId)pendingMask=null;
        try {await call('guard-cancel',{grant_id:grantId});} catch {}
      }
      const allowed=['guard_not_on','missing_config','invalid_config','ui_auth_failed','ui_job_not_found','analysis_busy','ui_invalid_request','ui_body_too_large','ui_content_type','ui_http_failed','guard_unavailable','local_check_failed','mode_changed','draft_changed','bad_approval','replacement_failed','replacement_mismatch','mask_confirmation_timeout','mask_confirmation_navigation_changed','send_button_unverified','invalid_result'];
      const reason=allowed.includes(e?.message)?e.message:'ui_analysis_unavailable';
      banner('HOLD',`${reason}\n제출하지 않았습니다.`);
    }
    finally {busy=false;}
  }
  function gate(e) {
    if(permit&&mode==='ON'&&(editor()?.innerText===permit.text||editor()?.value===permit.text)) {
      if(e.type==='click'&&!permit.click&&e.composedPath().includes(permit.button)){permit.click=true;return;}
      if(e.type==='submit'&&permit.click&&!permit.submit&&permit.form&&e.target===permit.form&&e.submitter===permit.button){permit.submit=true;return;}
    }
    if(!relevant(e)||mode==='OFF')return;
    e.preventDefault();e.stopImmediatePropagation();
    if(mode!=='ON'){banner('HOLD','프록시 상태를 확인하는 중입니다. 확인 후 다시 시도하세요.');refresh();return;}
    inspect();
  }
  for(const name of ['click','keydown','submit'])window.addEventListener(name,gate,true);
})();
