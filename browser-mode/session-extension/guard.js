// UI convenience guard; proxy is the enforcement boundary. Only explicitly approved synthetic trials may resume submission.
(() => {
  'use strict';
  const SEND = 'button[data-testid="send-button"],button[data-testid="composer-submit-button"],button[type="submit"][aria-label="보내기"]';
  const EDITOR = `#prompt-textarea,[data-testid="prompt-textarea"],form:has(${SEND}) [role="textbox"][contenteditable="true"]`;
  const VOICE = [
    'button[data-testid="composer-speech-button"]', 'button[data-testid="voice-mode-button"]',
    'button[data-testid="composer-dictate-button"]', 'button[aria-label="Dictate" i]',
    'button[aria-label="Start voice mode" i]', 'button[aria-label="Start Voice" i]',
    'button[aria-label="받아쓰기"]', 'button[aria-label="음성 모드 시작"]', 'button[aria-label="음성 모드 사용"]'
  ].join(',');
  let mode = 'UNKNOWN', busy = false;
  let permit = null;
  let pendingMask = null, scopeWatch = 0;
  let host, box, label, detail, freshChat;
  const scopeMessages = {
    scope_missing:'대화 정보를 받지 못했습니다. 시연용 확장 프로그램을 확인해 주세요.',
    scope_tab_unavailable:'현재 탭 주소를 읽지 못했습니다. 화면이 열린 뒤 다시 시도해 주세요.',
    scope_document_missing:'Chrome에서 현재 페이지 정보를 받지 못했습니다. 새 탭에서 시연을 시작해 주세요.',
    scope_document_invalid:'현재 페이지를 확인할 수 없습니다. 시연용 Chrome에서 새 채팅을 열어 주세요.',
    scope_client_invalid:'탭과 페이지 정보가 올바르지 않습니다. 시연용 Chrome에서 새 채팅을 열어 주세요.',
    scope_route_unsupported:'이 화면에서는 질문을 보낼 수 없습니다. 일반 새 채팅을 이용해 주세요.',
    scope_followups_disabled:'이번 실행에서는 후속 질문이 꺼져 있습니다.',
    scope_chat_unregistered:'이번 시연에서 시작한 대화가 아니거나 대화 등록이 만료됐습니다. 새 채팅에서 시작해 주세요.',
    scope_document_changed:'처음 승인한 탭이나 페이지가 바뀌었습니다. 기존 대화는 읽기만 가능합니다.',
    scope_chat_mismatch:'이번 탭에 등록된 대화와 다릅니다. 기존 대화는 읽기만 가능합니다.',
    scope_binding_pending:'대화 등록을 기다리고 있습니다. 첫 답변이 표시된 뒤 다시 시도해 주세요.',
    scope_binding_timeout:'대화 등록 시간이 지났습니다. 새 채팅에서 시작해 주세요.'
  };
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
  function banner(title, message, offerNewChat=false) {
    if (!host?.isConnected) {
      host = document.createElement('div');
      const root = host.attachShadow({mode:'closed'});
      const style = document.createElement('style');
      style.textContent = ':host{all:initial;position:fixed;z-index:2147483647;left:50%;top:76px;width:min(400px,calc(100vw - 32px));font:14px system-ui,sans-serif;color:#222}section{box-sizing:border-box;background:#fff;border:1px solid #d5d7da;border-radius:12px;box-shadow:0 6px 20px #0002;padding:16px;max-height:calc(100vh - 32px);overflow:auto}strong{display:block;margin-bottom:8px;font-size:16px}strong[data-state="BLOCK"]{color:#b42318}strong[data-state="HOLD"]{color:#946200}p{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5;margin:0 0 12px}button{font:inherit;border:1px solid #d5d7da;border-radius:6px;background:white;padding:5px 12px;cursor:pointer;color:inherit}@media(prefers-color-scheme:dark){:host{color:#f1f1f1}section{background:#242424;border-color:#505050}button{background:#303030;border-color:#555}strong[data-state="BLOCK"]{color:#ff9999}strong[data-state="HOLD"]{color:#ffd180}}';
      box = document.createElement('section');box.setAttribute('role','status');box.setAttribute('aria-live','polite');
      label = document.createElement('strong');detail = document.createElement('p');
      freshChat=document.createElement('a');freshChat.textContent='새 탭에서 새 채팅 열기';
      freshChat.href='https://chatgpt.com/';freshChat.target='_blank';freshChat.rel='noopener noreferrer';
      freshChat.style.marginRight='12px';freshChat.style.color='inherit';
      const close = document.createElement('button');close.textContent='닫기';close.onclick=()=>host.remove();
      box.append(label,detail,freshChat,close);root.append(style,box);(document.body||document.documentElement).append(host);
    }
    freshChat.hidden=!offerNewChat;
    label.textContent=title;detail.textContent=message;
    label.setAttribute('data-state', title);
    positionBanner();
  }
  async function call(command, extra={}) { const r=await chrome.runtime.sendMessage({command,...extra});if(!r||r.error)throw Error(r?.error||'local_check_failed');return r; }
  function discardMask() {
    const pending=pendingMask;pendingMask=null;
    if(pending)call('guard-cancel',{grant_id:pending.result.grant_id}).catch(()=>{});
  }
  function setMode(next) {
    mode=next;
    if(mode!=='ON'){scopeWatch++;discardMask();clearFiles();}
    renderTray();
  }
  async function refresh() {try {setMode((await call('guard-state')).mode);} catch {setMode('UNKNOWN');}}
  chrome.runtime.onMessage.addListener((msg,sender,reply)=>{
    if(sender.id!==chrome.runtime.id)return;
    if(msg?.command==='guard-ready')reply({ready:true});
    if(msg?.command==='guard-mode' && ['ON','OFF','UNKNOWN'].includes(msg.mode))setMode(msg.mode);
  });
  refresh();
  // Reconcile lifecycle changes (e.g. page restoration).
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
  // Files remain in extension memory until an explicit submit. Never populate a site file input.
  let selection=[], selectionHref='', tray, fileLabel, removeFiles;
  function clearFiles() {
    selection=[];selectionHref='';
    if(fileLabel)fileLabel.textContent='';
    if(removeFiles)removeFiles.hidden=true;
  }
  function stage(files) {
    if(busy || mode!=='ON'||pendingMask||!editor()||!files.length)return;
    if(files.length>5) {
      banner('HOLD','한 번에 최대 5개까지 선택할 수 있습니다. 파일을 다시 선택하세요.');
      clearFiles();return;
    }
    selection=[...files];selectionHref=location.href;
    renderTray();
    if(fileLabel)fileLabel.textContent=selection.map(f=>f.name).join(', ');
    if(removeFiles)removeFiles.hidden=false;
    if(selection.reduce((sum,f)=>sum+f.size,0)>12*1024*1024)
      banner('HOLD','첨부 용량 합계는 12MB 이하여야 합니다.');
  }
  function choose(folder) {
    if(busy || pendingMask || mode!=='ON')return;
    const input=document.createElement('input');
    input.type='file';input.multiple=true;input.webkitdirectory=folder;
    const href=location.href;
    input.onchange=()=>{if(href===location.href)stage(input.files);};
    input.click();
  }
  function renderTray() {
    if(typeof MutationObserver==='undefined')return;
    if(selectionHref && selectionHref!==location.href)clearFiles();
    const input=mode==='ON' && editor();
    const anchor=input && (input.closest('form')||input.parentElement);
    if(!anchor || !anchor.parentElement){tray?.remove();return;}
    if(!tray){
      tray=document.createElement('div');
      const root=tray.attachShadow({mode:'closed'});
      const style=document.createElement('style');
      style.textContent=':host{display:block;margin:6px 0;color:inherit;font:14px/1.45 system-ui}section{display:flex;align-items:center;gap:8px;flex-wrap:wrap}button{color:inherit;background:transparent;border:1px solid #8293a2;border-radius:7px;font:inherit;cursor:pointer;padding:5px 10px}span{overflow-wrap:anywhere;max-width:100%}';
      const row=document.createElement('section');
      const add=(label,fn)=>{
        const button=document.createElement('button');
        button.type='button';button.textContent=label;
        button.onclick=e=>{if(e.isTrusted){e.stopPropagation();fn();}};
        row.append(button);return button;
      };
      add('파일 검사',()=>choose(false));add('폴더 검사',()=>choose(true));
      fileLabel=document.createElement('span');row.append(fileLabel);
      removeFiles=add('첨부 취소',()=>{if(!busy)clearFiles();});removeFiles.hidden=true;
      root.append(style,row);
    }
    if(tray.parentElement!==anchor.parentElement)anchor.after(tray);
  }
  if(typeof MutationObserver!=='undefined'){
    let scheduled=false;
    new MutationObserver(()=>{
      if(scheduled)return;
      scheduled=true;
      requestAnimationFrame(()=>{scheduled=false;renderTray();});
    }).observe(document,{childList:true,subtree:true});
  }
  async function filePayload(files) {
    const tooBig=files.reduce((total,f)=>total+f.size,0)>12*1024*1024;
    const attachments=[];
    for(const file of files){
      const path=file.webkitRelativePath||file.name;
      let data='';
      if(!tooBig)data=await new Promise((resolve,reject)=>{
        const reader=new FileReader();
        reader.onload=()=>resolve(String(reader.result).split(',')[1]);
        reader.onerror=reader.onabort=()=>reject(Error('attachment_read_failed'));
        reader.readAsDataURL(file);
      });
      attachments.push({path,data});
    }
    return {attachments,attachment_error:tooBig};
  }
  function blockMedia(e) {
    if(mode==='OFF')return false;
    const target=e.target instanceof Element ? e.target : null;
    const voice=e.type==='click' && target?.closest(VOICE);
    const file=target?.closest('input[type="file"]');
    const transfer=e.type==='drop' ? e.dataTransfer : e.type==='paste' ? e.clipboardData : null;
    if(!voice && !file && !transfer?.types?.includes('Files'))return false;
    e.preventDefault();e.stopImmediatePropagation();
    if(file && (e.type==='input'||e.type==='change'))file.value='';
    if(mode==='ON' && transfer?.files?.length && e.isTrusted &&
       (isComposerTarget(target)||editor()?.closest('form')?.contains(target))){
      stage(transfer.files);
    }else if(mode!=='ON'){
      banner('HOLD','프록시 상태를 확인하고 있습니다.');refresh();
    }else{
      banner('BLOCK',voice?'실시간 음성은 차단됩니다. 녹음 파일을 파일 검사에서 선택하세요.':'원본 업로드는 차단됩니다. 입력창의 파일 검사 또는 폴더 검사를 이용하세요.');
    }
    return true;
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
  for(const type of ['paste','beforeinput','input','drop','change']) window.addEventListener(type,e=>{
    if(!blockMedia(e) && type!=='drop' && type!=='change')observeNativeEdit(e);
  },true);
  function watchNewChat(startHref, rootGrant) {
    // After a released synthetic root submission, register the first canonical
    // conversation URL observed in this same top-level document. Never collect
    // cookies, messages or auth data; the background derives the scope itself.
    const root=/^https:\/\/chatgpt\.com\/(?:[?#].*)?$/;
    const local=/^https:\/\/chatgpt\.com\/c\/local-chatgpt(?:%3a|:)/i;
    const canonical=/^https:\/\/chatgpt\.com\/c\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/?(?:[?#].*)?$/i;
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
        if(!selection.containsNode?.(ed,true) && selection.toString()!==original)return false;
      }
      if(typeof ed.value!=='string' && approved.includes('\n')) {
        // Chrome creates an extra empty paragraph when insertText sees consecutive newlines.
        const lines=approved.split('\n');
        for(let i=0;i<lines.length;i++){
          if(i&&!document.execCommand('insertLineBreak',false))return false;
          if(lines[i]&&!document.execCommand('insertText',false,lines[i]))return false;
        }
      } else if(!document.execCommand('insertText',false,approved))return false;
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
      if(prompt.length>65536) {banner('HOLD','editor_too_long\n입력 길이 제한을 초과했습니다. 전송하지 않았습니다.');return;}
      if(selection.length && selectionHref!==startHref){clearFiles();banner('HOLD','대화가 변경됐습니다. 첨부를 다시 선택하세요.');return;}
      const selected=selection;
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
        banner('검사 중','보안 엔진이 분석 중입니다. 아직 ChatGPT 대화에 제출하지 않았습니다.');
        const extra=selected.length ? await filePayload(selected) : {};
        if(mode!=='ON'||startHref!==location.href||selection!==selected)throw Error('draft_changed');
        r=await call('guard-start',{prompt,...extra});
        const job=r.job_id;
        const deadline=Date.now()+(selected.length?390000:210000);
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
        if(location.href!==startHref||selection!==selected)throw Error('draft_changed');
        const text=el=>typeof el?.value==='string'?el.value:el?.innerText;
        if(editor()!==ed||!ed.isConnected||text(ed)!==prompt)throw Error('draft_changed');
        const expanded=selected.length>0 && r.attachment_text===true;
        if(typeof approved!=='string'||!approved.trim()||approved.length>8192||
           (selected.length&&!expanded)||(r.action==='ALLOW'&&approved!==prompt&&!expanded)||
           (r.action==='MASK'&&(confirmedMask?approved!==prompt:approved===prompt)))throw Error('bad_approval');
        if(expanded && !confirmedMask){
          if(r.action==='ALLOW'&&!approved.startsWith(prompt+'\n\n[첨부 '))throw Error('bad_approval');
          const pending={result:r,href:startHref,edited:false,nativeInput:false,expires:Date.now()+45000};
          pendingMask=pending;clearFiles();
          const edited=await nativeMask(ed,prompt,approved,pending);
          if(pendingMask!==pending||mode!=='ON'||location.href!==startHref)throw Error('mode_changed');
          banner('첨부 검사 완료',edited?
            '원본 파일은 전송하지 않습니다. 변환된 본문을 확인하고 45초 안에 다시 보내기를 누르세요.':
            '입력창 전체를 아래 승인된 문장으로 교체한 뒤 다시 보내세요. 원본 파일은 전송하지 않습니다.\n\n'+approved);
          return;
        }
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
        // A click confirms neither proxy release nor delivery to ChatGPT.
        host?.remove();
        return;
      }
      if(r.state!=='done'||r.may_submit!==false)throw Error('invalid_result');
      const action=['BLOCK','HOLD','ALLOW','MASK'].includes(r.action)?r.action:'HOLD';
      const reason=/^[a-zA-Z0-9_.-]{1,80}$/.test(r.reason_code)?r.reason_code:'ui_analysis_unavailable';
      if(action==='HOLD'&&reason==='pilot_chat_scope_unverified'){
        const code=Object.hasOwn(scopeMessages,r.scope_detail)?r.scope_detail:'scope_missing';
        banner('HOLD',scopeMessages[code]+'\n전송하지 않았습니다. 입력 내용은 그대로 남아 있습니다.\n'+code,code!=='scope_binding_pending');
        return;
      }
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
    if(mode==='OFF')return;
    if(e.type==='click' && blockMedia(e))return;
    if(permit&&mode==='ON'&&(editor()?.innerText===permit.text||editor()?.value===permit.text)) {
      if(e.type==='click'&&!permit.click&&e.composedPath().includes(permit.button)){permit.click=true;return;}
      if(e.type==='submit'&&permit.click&&!permit.submit&&permit.form&&e.target===permit.form&&e.submitter===permit.button){permit.submit=true;return;}
    }
    if(!relevant(e))return;
    e.preventDefault();e.stopImmediatePropagation();
    if(mode!=='ON'){banner('HOLD','프록시 상태를 확인하는 중입니다. 확인 후 다시 시도하세요.');refresh();return;}
    inspect();
  }
  for(const name of ['click','keydown','submit'])window.addEventListener(name,gate,true);
})();
