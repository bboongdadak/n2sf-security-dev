// UI convenience guard; proxy is the enforcement boundary. Only explicitly approved synthetic trials may resume submission.
(() => {
  'use strict';
  const NEW_CHAT = /^https:\/\/chatgpt\.com\/(?:[?#].*)?$/;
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
  let pendingMask = null, waitingReview = null, scopeWatch = 0;
  let host;
  const scopeMessages = {
    scope_missing:'대화 정보를 받지 못했습니다. 시연용 확장 프로그램을 확인해 주세요.',
    scope_tab_unavailable:'현재 탭 주소를 읽지 못했습니다. 화면이 열린 뒤 다시 시도해 주세요.',
    scope_document_missing:'Chrome에서 현재 페이지 정보를 받지 못했습니다. 새 탭에서 시연을 시작해 주세요.',
    scope_document_invalid:'현재 페이지를 확인할 수 없습니다. 시연용 Chrome에서 새 채팅을 열어 주세요.',
    scope_client_invalid:'탭과 페이지 정보가 올바르지 않습니다. 시연용 Chrome에서 새 채팅을 열어 주세요.',
    scope_route_unsupported:'이 화면에서는 질문을 보낼 수 없습니다. 일반 새 채팅을 이용해 주세요.',
    scope_followups_disabled:'이번 실행에서는 후속 질문이 꺼져 있습니다.',
    scope_chat_unregistered:'현재 탭에 등록된 대화가 없습니다. 새 채팅에서 시작해 주세요.',
    scope_document_changed:'처음 승인한 탭이나 페이지가 바뀌었습니다. 기존 대화는 읽기만 가능합니다.',
    scope_chat_mismatch:'이번 탭에 등록된 대화와 다릅니다. 기존 대화는 읽기만 가능합니다.',
    scope_binding_pending:'대화 등록을 기다리고 있습니다. 첫 답변이 표시된 뒤 다시 시도해 주세요.',
    scope_binding_timeout:'대화 등록 시간이 지났습니다. 새 채팅에서 시작해 주세요.'
  };
  const attachmentMessages = {
    attachment_unsupported:'지원하지 않는 파일 형식입니다. 이미지는 PNG, JPG, JPEG, WebP, BMP 또는 정지 GIF로 첨부해 주세요.',
    attachment_format_mismatch:'파일 형식과 확장자가 일치하지 않거나 파일을 읽을 수 없습니다. 파일을 다시 저장해 주세요.',
    image_text_missing:'이미지에서 글자를 읽지 못했습니다. 글자가 선명한 이미지로 다시 시도해 주세요.',
    image_multiple_frames:'움직이는 이미지는 검사할 수 없습니다. 한 장의 정지 이미지를 첨부해 주세요.',
    image_size_invalid:'이미지는 가로와 세로 각각 8,192픽셀 이하, 전체 1,600만 픽셀 이하여야 합니다.',
    ocr_unavailable:'이미지 문자 인식 도구를 사용할 수 없습니다. 보안팀에 문의하세요.'
  };
  // Banner layout only. Do not change submit/inspection decisions.
  function positionBanner() {
    if (!host?.isConnected || host.hasAttribute('data-modal')) return;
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
  function warningIcon() {
    const svgElement=(tag,attributes)=>{
      const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for(const [key,value] of Object.entries(attributes))el.setAttribute(key,value);
      return el;
    };
    const icon=svgElement('svg',{viewBox:'0 0 48 48','aria-hidden':'true'});
    icon.append(
      svgElement('circle',{cx:24,cy:24,r:24,fill:'#fff0ee'}),
      svgElement('path',{d:'M24 10 36 15V23Q35 32 24 38Q13 32 12 23V15Z',fill:'none',stroke:'#b63829','stroke-width':2.5,'stroke-linejoin':'round'}),
      svgElement('path',{d:'M24 18V24M24 29V29.2',stroke:'#b63829','stroke-width':3,'stroke-linecap':'round'})
    );
    return icon;
  }
  function banner(title, message, code='', offerNewChat=false, onCancel=null) {
    if(waitingReview && !onCancel)return;
    const warning=title==='BLOCK'||title==='HOLD';
    host?.remove();
    host=document.createElement('div');
    const container=host;
    const root=host.attachShadow({mode:'closed'});
    const style=document.createElement('style');
    // Keep the warning dialog in sync with the proxy's blocked.html.
    style.textContent=`
      :host { all:initial; color-scheme:light; position:fixed; z-index:2147483647;
        width:min(388px,calc(100vw - 32px)); left:50%; top:76px }
      * { box-sizing:border-box }
      dialog,aside { padding:clamp(22px,5vw,32px); overflow:auto; overscroll-behavior:contain;
        max-height:calc(100dvh - 32px); background:white; color:#132941;
        font:16px/1.6 "Malgun Gothic",system-ui,sans-serif; word-break:keep-all;
        border:1px solid #d6dfe9; border-radius:18px;
        box-shadow:0 18px 60px #0f233e20,0 2px 8px #0f233e09 }
      dialog { position:fixed; inset:0; margin:auto; width:min(388px,calc(100% - 32px)); max-width:none }
      dialog::backdrop { background:#10243b40 }
      header { display:flex; gap:14px; align-items:center }
      svg { flex:none; width:46px; height:46px }
      h1 { margin:0; font-size:26px; line-height:1.25; letter-spacing:-.02em }
      p { margin:20px 0; white-space:pre-wrap; overflow-wrap:anywhere; letter-spacing:-.02em }
      section { padding:13px 16px; border-radius:9px; background:#f0f4f8 }
      span { display:block; color:#4a5d73; font-size:14px; font-weight:600 }
      code { display:block; margin-top:3px; font:15px/1.5 Consolas,monospace;
        overflow-wrap:anywhere; word-break:normal; user-select:all }
      a { display:block; width:fit-content; margin:16px auto 0; color:#234e76; text-underline-offset:3px }
      button { display:block; width:100%; margin-top:24px; background:#193752; padding:12px;
        border:0; border-radius:9px; color:white; font:inherit; font-weight:600; cursor:pointer }
      button:hover { background:#234e76 }
      :focus-visible { outline:3px solid #3778be; outline-offset:3px }
      aside { padding:20px; font-size:15px }
      aside h1 { font-size:18px }
      aside p { margin:8px 0 0 }
      aside button { margin-top:14px; padding:8px }
    `;
    const box=document.createElement(warning?'dialog':'aside');
    const header=document.createElement('header');
    const heading=document.createElement('h1');
    heading.id='title';
    heading.textContent=title==='BLOCK'?'전송 차단':title==='HOLD'?'전송 보류':title;
    const detail=document.createElement('p');
    detail.id='message';
    detail.textContent=message;
    if(warning) {
      host.setAttribute('data-modal','');
      box.setAttribute('role','alertdialog');
      box.setAttribute('aria-modal','true');
      box.setAttribute('aria-labelledby','title');
      box.setAttribute('aria-describedby',code?'message code':'message');
      box.setAttribute('data-action',title);
      header.append(warningIcon());
    } else {
      box.setAttribute('role','status');
      box.setAttribute('aria-live','polite');
    }
    header.append(heading);
    box.append(header,detail);
    if(code) {
      const panel=document.createElement('section');
      const label=document.createElement('span');
      label.textContent='에러 코드';
      const value=document.createElement('code');
      value.id='code';
      value.textContent=code;
      panel.append(label,value);
      box.append(panel);
    }
    if(offerNewChat) {
      const freshChat=document.createElement('a');
      freshChat.textContent='새 탭에서 새 채팅 열기';
      freshChat.href='https://chatgpt.com/';
      freshChat.target='_blank';
      freshChat.rel='noopener noreferrer';
      box.append(freshChat);
    }
    const close=document.createElement('button');
    close.type='button';
    close.textContent=onCancel?'요청 취소':warning?'확인':'닫기';
    close.autofocus=warning;
    close.onclick=onCancel||(()=>warning?box.close():container.remove());
    box.append(close);
    root.append(style,box);
    (document.body||document.documentElement).append(host);
    if(warning) {
      box.onclose=()=>container.remove();
      box.showModal();
    } else positionBanner();
  }
  async function call(command, extra={}) {
    let r;
    try {r=await chrome.runtime.sendMessage({command,...extra});}
    catch {throw Error(command==='guard-confirm-review'?'review_no_response':'guard_unavailable');}
    if(!r)throw Error(command==='guard-confirm-review'?'review_no_response':'guard_unavailable');
    if(r.error)throw Error(r.error);
    return r;
  }
  function discardMask() {
    const pending=pendingMask;pendingMask=null;
    if(pending?.result.confirmation_required)call('guard-cancel-review',{job_id:pending.result.job_id}).catch(()=>{});
    else if(pending)call('guard-cancel',{grant_id:pending.result.grant_id}).catch(()=>{});
  }
  function cancelReview(reason='review_cancelled') {
    const wait=waitingReview;
    if(!wait||wait.cancelled)return;
    wait.cancelled=reason;
    call('guard-cancel-review',{job_id:wait.job}).catch(()=>{});
    wait.wake?.();
  }
  function confirmReview(pending, message) {
    pending.ready=true;
    const revoke=()=>{
      if(pendingMask!==pending)return;
      discardMask();
      host?.remove();
    };
    banner('관리자 승인 완료',message,'',false,revoke);
    setTimeout(()=>{
      if(pendingMask!==pending)return;
      revoke();
      banner('전송 시간 만료','45초가 지나 전송하지 않았습니다. 다시 검사해 주세요.');
    },Math.max(0,pending.expires-Date.now()));
  }
  window.addEventListener('pagehide',()=>{
    cancelReview();
    if(pendingMask?.result.admin_approved)discardMask();
  });
  function setMode(next) {
    mode=next;
    if(mode!=='ON'){scopeWatch++;cancelReview('review_context_changed');discardMask();clearFiles();}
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
  const sendMessages={
    send_button_disabled:'ChatGPT의 보내기 버튼이 비활성 상태입니다. 이전 답변이 끝난 뒤 입력 내용을 확인하고 버튼이 켜지면 다시 보내세요.',
    send_button_missing:'현재 입력창에서 보내기 버튼을 찾지 못했습니다. 답변이 끝나고 보내기 버튼이 나타나면 다시 보내세요.',
    send_button_ambiguous:'현재 입력창에 보내기 버튼이 여러 개 있어 전송을 중단했습니다.',
    send_button_click_failed:'보내기 버튼을 눌렀지만 클릭을 확인하지 못했습니다. 전송 내역을 확인해 주세요.'
  };
  function sendState(ed) {
    const form=ed.closest('form');
    const buttons=[...document.querySelectorAll(SEND)].filter(b=>
      (b.form||b.closest('form'))===form&&b.getClientRects().length&&
      !b.closest('[hidden],[inert],[aria-hidden="true"]')&&!b.matches?.(VOICE));
    const enabled=buttons.filter(b=>!b.disabled&&!b.matches?.(':disabled')&&!b.closest('[aria-disabled="true"]'));
    if(enabled.length===1)return {button:enabled[0]};
    return {reason:enabled.length?'send_button_ambiguous':buttons.length?'send_button_disabled':'send_button_missing'};
  }
  // ChatGPT can replace its controls while a turn finishes. Never force-enable a button.
  async function waitForSend(ed,validate) {
    const deadline=Date.now()+1000;
    for(let i=0;i<=10;i++) {
      validate();
      const {button,reason}=sendState(ed);
      if(button)return;
      if(i===10||Date.now()>=deadline)throw Error(reason);
      await new Promise(resolve=>setTimeout(resolve,100));
      if(document.hidden||Date.now()>deadline+100)throw Error(reason);
    }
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
  let selection=[], selectionHref='', tray, fileLabel;
  function clearFiles() {
    selection=[];selectionHref='';
    if(fileLabel)fileLabel.textContent='';
    tray?.remove();
  }
  function canAttach() {
    if(mode!=='ON') {
      banner('HOLD','프록시 상태를 확인하고 있습니다.');refresh();return false;
    }
    if(busy||pendingMask) {
      banner('HOLD','진행 중인 검사를 마친 뒤 파일을 선택하세요.');return false;
    }
    // The empty home composer can show a voice control until the user starts typing.
    // inspect() still requires a single editor at submission.
    if(!NEW_CHAT.test(location.href) && !editor()) {
      banner('HOLD','채팅 입력창에서 파일을 첨부하세요.');return false;
    }
    return true;
  }
  function stage(files) {
    if(!files.length || !canAttach())return;
    if(selectionHref!==location.href)clearFiles();
    const next=[...selection,...files];
    if(next.length>5) {
      banner('HOLD','한 번에 최대 5개까지 선택할 수 있습니다. 파일을 다시 선택하세요.');
      return;
    }
    if(new Set(next.map(f=>f.name)).size!==next.length) {
      banner('HOLD','같은 이름의 파일이 있습니다. 기존 첨부를 취소하거나 파일명을 바꿔 주세요.');
      return;
    }
    selection=next;selectionHref=location.href;
    renderTray();
    if(fileLabel)fileLabel.textContent=selection.map(f=>f.name).join(', ');
    if(selection.reduce((sum,f)=>sum+f.size,0)>12*1024*1024)
      banner('HOLD','첨부 용량 합계는 12MB 이하여야 합니다.');
  }
  function chooseAttachment() {
    if(!canAttach() || !navigator.userActivation.isActive)return;
    // Keep this input detached, in the extension's isolated world.
    const input=document.createElement('input');
    input.type='file';input.multiple=true;
    const href=location.href, previous=selection;
    input.onchange=e=>{
      if(e.isTrusted && href===location.href && selection===previous && mode==='ON')stage(input.files);
    };
    input.click();
  }
  window.addEventListener('n2sf:attachment-picker',e=>{
    e.stopImmediatePropagation();
    if(mode==='OFF'){e.preventDefault();return;}
    chooseAttachment();
  },true);
  function attachmentForm(input) {
    if(input)return input.closest('form');
    if(!NEW_CHAT.test(location.href))return null;
    const forms=[...document.querySelectorAll('form:has('+VOICE+')')].filter(form=>form.getClientRects().length);
    return forms.length===1 ? forms[0] : null;
  }
  function renderTray() {
    if(typeof MutationObserver==='undefined')return;
    if(selectionHref && selectionHref!==location.href)clearFiles();
    if(!selection.length)return;
    const input=editor();
    const anchor=attachmentForm(input)||input?.parentElement;
    if(!tray){
      tray=document.createElement('div');
      const root=tray.attachShadow({mode:'closed'});
      const style=document.createElement('style');
      style.textContent=':host{display:block;margin:6px 0;color:inherit;font:14px/1.45 system-ui}section{display:flex;align-items:center;gap:8px;flex-wrap:wrap}button{color:inherit;background:transparent;border:1px solid #8293a2;border-radius:7px;font:inherit;cursor:pointer;padding:5px 10px}span{overflow-wrap:anywhere;max-width:100%}';
      style.textContent+=':host([data-floating]){position:fixed;bottom:16px;left:50%;transform:translateX(-50%);z-index:2147483646;width:max-content;max-width:calc(100vw - 32px);box-sizing:border-box;padding:10px 16px;background:#fff;color:#132941;border:1px solid #d6dfe9;border-radius:10px}';
      const row=document.createElement('section');
      row.setAttribute('aria-label','검사할 첨부 파일');
      fileLabel=document.createElement('span');
      fileLabel.setAttribute('aria-live','polite');
      const remove=document.createElement('button');
      remove.type='button';remove.textContent='첨부 취소';
      remove.onclick=e=>{if(e.isTrusted&&!busy){e.stopPropagation();clearFiles();}};
      row.append(fileLabel,remove);
      root.append(style,row);
    }
    tray.toggleAttribute('data-floating',!anchor?.parentElement);
    if(anchor?.parentElement){
      if(tray.previousElementSibling!==anchor)anchor.after(tray);
    }else if(tray.parentElement!==document.body)document.body.append(tray);
  }
  if(typeof MutationObserver!=='undefined'){
    let scheduled=false;
    new MutationObserver(()=>{
      // ChatGPT can switch conversations without unloading the document.
      if(pendingMask?.result.confirmation_required && pendingMask.href!==location.href){
        discardMask();host?.remove();
      }
      if(scheduled||!selection.length)return;
      scheduled=true;
      requestAnimationFrame(()=>{scheduled=false;renderTray();});
    }).observe(document,{childList:true,subtree:true,attributeFilter:['data-testid','aria-label','id','role','contenteditable']});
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
    if(file && e.type==='click'){
      chooseAttachment();
      return true;
    }
    if(file && (e.type==='input'||e.type==='change')){
      const files=Array.from(file.files||[]);
      file.value='';
      if(e.isTrusted) {
        if(files.length)stage(files);
        return true;
      }
    }
    if(mode==='ON' && transfer?.files?.length && e.isTrusted &&
       (isComposerTarget(target)||attachmentForm(editor())?.contains(target))){
      stage(transfer.files);
    }else if(mode!=='ON'){
      banner('HOLD','프록시 상태를 확인하고 있습니다.');refresh();
    }else{
      banner('BLOCK',voice?'실시간 음성은 차단됩니다. 입력창의 + 메뉴에서 녹음 파일을 첨부하세요.':'원본 업로드는 차단됩니다. 입력창의 + 메뉴에서 파일을 첨부하세요.');
    }
    return true;
  }
  // Capture native editing before a framework can replace its editor node.
  // Never read clipboard contents or event data. Exact final text is still mandatory.
  function observeNativeEdit(e) {
    if(waitingReview && e.isTrusted && e.type==='input' && isComposerTarget(e.target))cancelReview('review_context_changed');
    const p=pendingMask;
    if(!p || !e.isTrusted || location.href!==p.href || Date.now()>=p.expires) return;
    if(p.result.confirmation_required&&p.ready) {
      if(e.type==='input'&&isComposerTarget(e.target)) {
        const current=editor();
        const text=typeof current?.value==='string'?current.value:current?.innerText;
        if(!p.edited&&text===p.result.approved_prompt)p.edited=true;
        else {discardMask();host?.remove();}
      }
      return;
    }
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
    const local=/^https:\/\/chatgpt\.com\/c\/local-chatgpt(?:%3a|:)/i;
    const canonical=/^https:\/\/chatgpt\.com\/c\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/?(?:[?#].*)?$/i;
    if(!NEW_CHAT.test(startHref))return;
    const watch=++scopeWatch, deadline=Date.now()+90000;
    async function probe(){
      if(watch!==scopeWatch||mode!=='ON'||Date.now()>=deadline)return;
      const href=location.href;
      if(canonical.test(href)){
        try {if((await call('guard-bind',{grant_id:rootGrant})).bound===true)return;}catch{}
      }else if(!NEW_CHAT.test(href)&&!local.test(href))return;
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
  async function awaitReview(job, result, unchanged) {
    if(!/^ui-[a-f0-9]{32}$/.test(job)||result.job_id!==job)throw Error('invalid_result');
    const expires=Math.min(Date.parse(result.expires_at),Date.now()+300000);
    if(!Number.isFinite(expires))throw Error('invalid_result');
    const wait=waitingReview={job};
    try {
      const time=new Date(expires).toLocaleTimeString('ko-KR',{hour12:false});
      banner('관리자 승인 대기',time+'까지 이 탭을 열어 두세요. 내용을 수정하면 요청이 취소됩니다.','',false,
        ()=>cancelReview());
      while(result.state==='review'&&!wait.cancelled) {
        if(!unchanged())cancelReview('review_context_changed');
        if(Date.now()>=expires)cancelReview('review_expired');
        if(wait.cancelled)break;
        await new Promise(resolve=>{wait.wake=resolve;setTimeout(resolve,Math.min(2000,expires-Date.now()));});
        if(!unchanged())cancelReview('review_context_changed');
        if(wait.cancelled)break;
        result=await call('guard-poll',{job_id:job});
        if(result.state==='review'&&result.job_id!==job)throw Error('invalid_result');
      }
      if(!unchanged())cancelReview('review_context_changed');
      if(wait.cancelled || result.may_submit) {
        if(result.grant_id)call('guard-cancel',{grant_id:result.grant_id}).catch(()=>{});
        if(!wait.cancelled)throw Error('invalid_result');
        return {state:'done',action:'HOLD',reason_code:wait.cancelled,may_submit:false};
      }
      return result;
    } catch(error) {
      cancelReview();
      throw error;
    } finally {
      waitingReview=null;
    }
  }
  async function inspect() {
    if(busy)return;
    busy=true;
    let grantId=null, submitted=false, reviewJob=null;
    const startHref=location.href;
    try {
      const candidates=editorCandidates();
      if(candidates.length!==1) {
        discardMask();
        if(!candidates.length)banner('HOLD','입력창을 찾지 못했습니다.','editor_not_found');
        else banner('HOLD','입력창이 여러 개여서 전송을 보류했습니다.','editor_ambiguous');
        return;
      }
      let ed=candidates[0]; const prompt=typeof ed.value==='string'?ed.value:ed.innerText;
      if(typeof prompt!=='string'||!prompt.trim()) {banner('HOLD','입력 내용이 비어 있습니다.','editor_empty');return;}
      if(prompt.length>65536) {banner('HOLD','입력 길이 제한을 초과했습니다.','editor_too_long');return;}
      if(selection.length && selectionHref!==startHref){clearFiles();banner('HOLD','대화가 변경됐습니다. 첨부를 다시 선택하세요.');return;}
      const selected=selection, initialPending=pendingMask;
      const sameDraft=()=>mode==='ON'&&location.href===startHref&&selection===selected&&editor()===ed&&
        ed.isConnected&&(typeof ed.value==='string'?ed.value:ed.innerText)===prompt;
      // A retained Chrome profile may still run a worker that only supports polling.
      const worker=await call('guard-state');
      if(worker.mode!=='ON'||mode!=='ON')throw Error('mode_changed');
      if(worker.reviewProtocol!==1) {
        banner('HOLD','확장 프로그램을 업데이트해야 합니다. chrome://extensions에서 N2SF Browser Session을 새로고침한 뒤 ChatGPT 탭을 새로고침하세요.','extension_update_required');
        return;
      }
      const validateDraft=()=>{
        if(initialPending!==pendingMask||!sameDraft())throw Error('draft_changed');
      };
      // Enter can fire even when the site would not accept a click. Do not spend
      // an analysis call or claim an administrator approval until it is ready.
      await waitForSend(ed,validateDraft);
      validateDraft();
      let r, confirmedMask=false, confirmation=null;
      if(pendingMask) {
        const pending=pendingMask;
        if(pending.result.confirmation_required && (Date.now()>=pending.expires||location.href!==pending.href||
           prompt!==pending.result.approved_prompt||document.hidden||document.hasFocus?.()===false)){
          const reason=Date.now()>=pending.expires?'review_expired':'review_context_changed';
          discardMask();banner('HOLD','시간이 지났거나 내용이 바뀌었습니다. 다시 검사해 주세요.',reason);return;
        }
        if(Date.now()>=pending.expires || location.href!==pending.href) {
          const reason=Date.now()>=pending.expires?'mask_confirmation_timeout':'mask_confirmation_navigation_changed';
          discardMask();banner('HOLD','원문으로 다시 검사를 시작해 주세요.',reason);return;
        }
        if(prompt!==pending.result.approved_prompt) {
          const expected=pending.result.approved_prompt;
          const hint=prompt.trim()===expected.trim()?' (앞뒤 공백 또는 줄바꿈 차이)':'';
          banner('HOLD',`승인된 문장과 다릅니다.${hint}\n현재 ${prompt.length}자 / 승인된 문장 ${expected.length}자. 전송하지 않았습니다.\n아래 마스킹본으로 입력창 전체를 교체하세요.\n\n${expected}`,'replacement_mismatch');return;
        }
        if(!pending.edited) {
          banner('HOLD','실제 입력 변경 이벤트를 확인하지 못했습니다. 전송하지 않았습니다. 입력창 전체를 선택하고 직접 붙여넣어 주세요.\n\n'+pending.result.approved_prompt,'mask_edit_not_observed');return;
        }
        pendingMask=null;r=pending.result;confirmedMask=true;confirmation=pending;
        if(r.confirmation_required) {
          reviewJob=r.job_id;
          try {
            r=await call('guard-confirm-review',{job_id:reviewJob});
          } catch(error) {
            if(!['review_no_response','guard_unavailable'].includes(error.message))throw error;
            // Never repeat a confirmation. Only restore the same unclaimed, unexpired preview.
            const current=await call('guard-poll',{job_id:reviewJob}).catch(()=>null);
            if(current?.state==='done'&&current.action==='ALLOW'&&current.confirmation_required===true&&
               current.admin_approved===true&&current.may_submit===false&&!current.grant_id&&
               current.job_id===reviewJob&&current.request_id===pending.result.request_id&&
               current.expires_at===pending.result.expires_at&&Date.now()<pending.expires&&
               current.approved_prompt===prompt&&sameDraft()) {
              pendingMask=pending;
              confirmReview(pending,'전송 확인에 실패했습니다. 승인은 유효합니다. 기한 안에 다시 보내기를 누르세요.');
              return;
            }
            throw Error('review_no_response');
          }
        }
      } else {
        banner('검사 중','보안 엔진이 분석 중입니다. 아직 ChatGPT 대화에 제출하지 않았습니다.');
        const extra=selected.length ? await filePayload(selected) : {};
        if(!sameDraft())throw Error('draft_changed');
        r=await call('guard-start',{prompt,...extra});
        const job=r.job_id;
        const deadline=Date.now()+(selected.length?390000:210000);
        while(r.state==='pending'&&Date.now()<deadline) {
          await new Promise(resolve=>setTimeout(resolve,1000));
          r=await call('guard-poll',{job_id:job});
        }
        if(r.state==='review')r=await awaitReview(job,r,sameDraft);
        if(r.confirmation_required===true) {
          reviewJob=job;
          if(!/^ui-[a-f0-9]{32}$/.test(job)||r.job_id!==job||!r.request_id||r.admin_approved!==true||
             r.state!=='done'||r.may_submit!==false||r.action!=='ALLOW'||r.grant_id)throw Error('bad_approval');
        }
      }
      const preview=!confirmation&&r.confirmation_required===true;
      if(preview || (r.state==='done' && r.may_submit===true && ['ALLOW','MASK'].includes(r.action))) {
        let expires=Date.now()+45000;
        if(preview) {
          expires=Math.min(expires,Date.parse(r.expires_at));
          if(!Number.isFinite(expires)||expires<=Date.now())throw Error('review_expired');
        } else {
          if(!/^[a-f0-9]{32}$/.test(r.grant_id||''))throw Error('bad_approval');
          grantId=r.grant_id;
          if(reviewJob||r.admin_approved) {
            if(!reviewJob||r.admin_approved!==true||r.action!=='ALLOW'||r.confirmation_required||
               r.request_id!==confirmation.result.request_id||r.approved_prompt!==confirmation.result.approved_prompt)
              throw Error('bad_approval');
          }
        }
        const approved=r.approved_prompt;
        if(location.origin!=='https://chatgpt.com'||mode!=='ON'||(await call('guard-state')).mode!=='ON'||mode!=='ON')throw Error('mode_changed');
        if(location.href!==startHref||selection!==selected)throw Error('draft_changed');
        const text=el=>typeof el?.value==='string'?el.value:el?.innerText;
        if(editor()!==ed||!ed.isConnected||text(ed)!==prompt)throw Error('draft_changed');
        const expanded=selected.length>0 && r.attachment_text===true;
        if(typeof approved!=='string'||!approved.trim()||approved.length>8192||
           (selected.length&&!expanded)||(r.action==='ALLOW'&&approved!==prompt&&!expanded)||
           (r.action==='MASK'&&(confirmedMask?approved!==prompt:!expanded&&approved===prompt)))throw Error('bad_approval');
        if(expanded && !confirmedMask){
          if(r.action==='ALLOW'&&!approved.startsWith(prompt+'\n\n[첨부 '))throw Error('bad_approval');
          // Removing all attachment text can leave the approved question unchanged.
          const removed=r.action==='MASK'&&approved===prompt;
          const pending={result:r,href:startHref,edited:removed,nativeInput:false,expires};
          pendingMask=pending;clearFiles();
          if(removed){
            banner('첨부 내용 제외','첨부에서 보호 대상 정보가 확인되어 질문만 남았습니다. 질문만 보내려면 45초 안에 다시 보내기를 누르세요.');
            return;
          }
          const edited=await nativeMask(ed,prompt,approved,pending);
          if(pendingMask!==pending||mode!=='ON'||location.href!==startHref)throw Error('mode_changed');
          const message=edited?
            '원본 파일은 전송하지 않습니다. 변환된 본문을 확인하고 45초 안에 다시 보내기를 누르세요.':
            '입력창 전체를 아래 승인된 문장으로 교체한 뒤 45초 안에 다시 보내세요. 원본 파일은 전송하지 않습니다.\n\n'+approved;
          if(preview){pending.edited=edited;confirmReview(pending,message);}
          else banner('첨부 검사 완료',message);
          return;
        }
        if(preview) {
          pendingMask={result:r,href:startHref,edited:true,expires};
          confirmReview(pendingMask,'아직 전송하지 않았습니다. 이 내용을 보내려면 45초 안에 다시 보내기를 누르세요.');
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
            banner('마스킹 확인','자동 마스킹 편집을 확인하지 못했습니다. 아래 마스킹본으로 입력창 전체를 직접 교체하고 다시 보내기를 누르세요. 아직 제출하지 않았습니다.\n\n'+approved);
            return;
          }
        }
        const validateApproved=()=>{
          if(confirmation && !reviewJob && Date.now()>=confirmation.expires)throw Error('mask_confirmation_timeout');
          if(confirmation && location.href!==confirmation.href)throw Error('mask_confirmation_navigation_changed');
          if(mode!=='ON'||selection!==selected)throw Error('draft_changed');
          if(r.admin_approved && (document.hidden||document.hasFocus?.()===false))throw Error('draft_changed');
          if(!ed||editor()!==ed||text(ed)!==approved||location.href!==startHref)throw Error('replacement_mismatch');
        };
        await waitForSend(ed,validateApproved);
        validateApproved();
        const {button,reason}=sendState(ed);
        if(!button)throw Error(reason);
        const form=button.form||ed.closest('form');
        permit={button,form,text:approved,click:false,submit:false};
        try {button.click();submitted=permit.click;if(!submitted)throw Error('send_button_click_failed');} finally {permit=null;}
        if(r.track_followups===true)watchNewChat(startHref,r.grant_id);
        // A click confirms neither proxy release nor delivery to ChatGPT.
        host?.remove();
        return;
      }
      if(r.state!=='done'||r.may_submit!==false)throw Error('invalid_result');
      const action=['BLOCK','HOLD','ALLOW','MASK'].includes(r.action)?r.action:'HOLD';
      const reason=typeof r.reason_code==='string'&&/^[a-zA-Z0-9_.-]{1,80}$/.test(r.reason_code)?r.reason_code:'ui_analysis_unavailable';
      if(action==='BLOCK'&&reason==='admin_rejected'){
        banner('BLOCK','관리자가 전송 요청을 거절했습니다.',reason);return;
      }
      const reviewMessages={
        review_expired:'관리자 승인 대기 시간이 지났습니다. 다시 검사해 주세요.',
        review_cancelled:'승인 요청을 취소했습니다. 전송하지 않았습니다.',
        review_context_changed:'입력 내용이나 대화 상태가 바뀌어 전송하지 않았습니다. 다시 검사해 주세요.'
      };
      if(action==='HOLD'&&Object.hasOwn(reviewMessages,reason)){
        banner('HOLD',reviewMessages[reason],reason);return;
      }
      if(action==='HOLD'&&reason==='pilot_chat_scope_unverified'){
        const code=Object.hasOwn(scopeMessages,r.scope_detail)?r.scope_detail:'scope_missing';
        banner('HOLD',scopeMessages[code],code,code!=='scope_binding_pending');
        return;
      }
      if(action==='HOLD'&&Object.hasOwn(attachmentMessages,reason)){
        banner('HOLD',attachmentMessages[reason],reason);
        return;
      }
      if(action==='BLOCK') {
        let message='보안 정책에 따라 전송을 차단했습니다.';
        if(reason==='original_grade_restricted')message='원문에 보호 대상 정보가 포함되어 있습니다.';
        if(reason==='combination_grade_restricted')message='이전 대화와 합치면 보호 정보가 드러납니다.';
        banner('BLOCK',message+'\n내용을 수정하거나 보안팀에 문의하세요.',reason);
      } else {
        const message=action==='HOLD'?'전송 가능 여부를 확인하지 못했습니다.':'전송 형식을 확인하지 못했습니다.';
        banner('HOLD',message+'\n아래 에러 코드와 함께 보안팀에 문의하세요.',reason);
      }
    } catch(e) {
      if(reviewJob&&!grantId) {
        if(pendingMask?.result.job_id===reviewJob)pendingMask=null;
        call('guard-cancel-review',{job_id:reviewJob}).catch(()=>{});
      }
      if(grantId&&!submitted) {
        if(pendingMask?.result.grant_id===grantId)pendingMask=null;
        try {await call('guard-cancel',{grant_id:grantId});} catch {}
      }
      if(e?.message==='review_no_response') {
        banner('HOLD','관리자 승인 상태를 확인할 수 없어 전송을 중단했습니다. 다시 검사해 주세요.','review_no_response');
        return;
      }
      if(Object.hasOwn(sendMessages,e?.message)){
        banner('HOLD',sendMessages[e.message],e.message);
        return;
      }
      const allowed=['guard_not_on','missing_config','invalid_config','ui_auth_failed','ui_job_not_found','analysis_busy','ui_invalid_request','ui_body_too_large','ui_content_type','ui_http_failed','guard_unavailable','mode_changed','draft_changed','bad_approval','replacement_failed','replacement_mismatch','mask_confirmation_timeout','mask_confirmation_navigation_changed','invalid_result','review_expired'];
      const reason=allowed.includes(e?.message)?e.message:'ui_analysis_unavailable';
      banner('HOLD','요청을 처리할 수 없습니다.\n아래 에러 코드와 함께 보안팀에 문의하세요.',reason);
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
    if(pendingMask?.result.admin_approved && (!e.isTrusted||e.type==='submit'||document.hidden))return;
    if(mode!=='ON'){banner('HOLD','프록시 상태를 확인하는 중입니다. 확인 후 다시 시도하세요.');refresh();return;}
    inspect();
  }
  for(const name of ['click','keydown','submit'])window.addEventListener(name,gate,true);
})();
