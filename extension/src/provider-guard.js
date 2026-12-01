(() => {
  const layouts = {
    'chatgpt.com': {
      editor: 'textarea#prompt-textarea, [contenteditable="true"]#prompt-textarea, ' +
        'form[data-chatgpt-composer] [data-composer-markdown].ProseMirror[role="textbox"][contenteditable="true"]',
      send: 'button[data-testid="send-button"], button#composer-submit-button[aria-label="Send prompt"], ' +
        'form[data-chatgpt-composer] button[type="submit"]:is([aria-label="보내기"], [aria-label="Send"], [aria-label="Send prompt"])',
      area: '[data-type="unified-composer"], [data-testid="composer"], form[data-chatgpt-composer]',
    },
    'claude.ai': {
      editor: '[contenteditable="true"][data-testid="chat-input"], .tiptap.ProseMirror[contenteditable="true"]',
      send: 'button[data-testid="send-button"], button[data-testid="send-message"], button[aria-label="Send message"], button[aria-label="메시지 보내기"]',
      area: '[data-testid="chat-input-container"], [data-testid="chat-composer"]',
    },
    'gemini.google.com': {
      editor: 'rich-textarea [contenteditable="true"].ql-editor, rich-textarea [contenteditable="true"][role="textbox"]',
      send: 'button.send-button, button[aria-label="Send message"], button[aria-label="메시지 보내기"]',
      area: 'input-area-v2, .input-area-container, .input-area',
    },
  };
  const layout = layouts[location.hostname];
  if (!layout || location.origin !== 'https://' + location.hostname || window !== window.top ||
      globalThis.n2sfProviderGuardInstalled) return;
  globalThis.n2sfProviderGuardInstalled = true;

  // A submit can be the first action after page load. Defer that one action until selection is known.
  let selected = null;
  let notice;
  const boundEditors = new WeakSet();
  const blockedEnter = new WeakSet();
  const composing = new WeakSet();
  const blocks = globalThis.createN2sfBlockNotices(layout);
  const mask = globalThis.createN2sfMaskSender({
    layout, enabled: () => selected === true, plainText, visible, locateArea, show, clearNotice,
    showBlock: (area, reason) => blocks.add(area, reason), requestDecision, report,
  });
  const preview = [
    '[data-testid="attachment-preview"]', '[data-testid="file-preview"]',
    '[data-testid="attachment-chip"]', '[data-testid^="file-thumbnail"]',
    '.attachment-preview', '.attachment-chip', '.file-preview',
    '[aria-label^="Remove attachment" i]', '[aria-label^="Remove file" i]',
    '[aria-label="첨부파일 삭제"]', '[aria-label="첨부파일 제거"]',
  ].join(',');

  function clearNotice() {
    notice?.remove();
    notice = null;
  }

  function show(message) {
    if (notice?.isConnected && notice.textContent === message) return;
    clearNotice();
    notice = document.createElement('aside');
    notice.setAttribute('role', 'alert');
    notice.setAttribute('data-n2sf-composer-notice', '');
    notice.style.cssText = 'position:fixed;bottom:1rem;right:1rem;z-index:2147483647;' +
      'max-width:min(32rem,85vw);padding:.8rem 1rem;border-radius:.5rem;' +
      'background:#163c35;color:white;font:14px/1.6 system-ui;white-space:pre-line';
    notice.textContent = message;
    (document.body || document.documentElement).append(notice);
  }

  function visible(editor) {
    if (editor.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
    const box = editor.getBoundingClientRect();
    const style = getComputedStyle(editor);
    return box.width > 0 && box.height > 0 && style.visibility === 'visible' &&
      style.opacity !== '0' && (!editor.checkVisibility ||
        editor.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}));
  }

  function locateArea(control, counterpart) {
    const form = control.form || control.closest('form');
    // Never pair a button inside a different form (login, search, etc.) with a chat editor.
    if (form) return form;
    const area = control.closest(layout.area);
    if (area) return area;
    // Some provider layouts use a small wrapper with no stable identifier.
    let ancestor = control.parentElement;
    for (let depth = 0; ancestor && depth < 7; depth++, ancestor = ancestor.parentElement) {
      if (ancestor.matches('main,body,html,header,aside,nav,article,[role="dialog"]')) break;
      if (ancestor.querySelector(counterpart)) return ancestor;
    }
    return null;
  }

  function plainText(editor, area) {
    // Check attachment presence only. File names, paths and contents are never read.
    if (area.querySelector(preview)) return null;
    for (const picker of area.querySelectorAll('input[type="file"]')) {
      if (picker.files?.length) return null;
    }
    if (editor instanceof HTMLTextAreaElement) return editor.value;
    if (editor.querySelector('[contenteditable="false"], img, svg, iframe, canvas, object, ' +
        'video, audio, input, button, a, [hidden], [aria-hidden="true"]')) return null;
    const text = editor.innerText;
    // Rich editors keep an empty paragraph/line-break placeholder after native deletion.
    if (editor.textContent === '' && /^[\r\n]*$/.test(text)) return '';
    // With rich or hidden content, the backing editor may serialize a different string.
    return text === editor.textContent ? text : null;
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  // One committed gesture, excluding pointer precursors, the subsequent form submit,
  // and the synthetic click used to send an approved masked draft.
  async function report(event, reason, decisionRequestId) {
    if (!event.isTrusted || (event.type !== 'click' &&
        (event.type !== 'keydown' || event.repeat))) return;
    const message = {type:'browser-decision', reason};
    if (decisionRequestId) message.decisionRequestId = decisionRequestId;
    try {
      await chrome.runtime.sendMessage(message);
    } catch {
      // The extension can be reloaded during page teardown.
    }
  }

  const serverReasons = {
    destination_denied: '등록되지 않은 목적지입니다.',
    permission_denied: '전송 권한이 없습니다.',
    context_unverified: '사용자 또는 세션을 확인할 수 없습니다.',
    permission_unverified: '전송 권한을 확인할 수 없습니다.',
    analysis_unavailable: '문장 분석 결과가 없습니다.',
    analysis_mismatch: '분석 결과가 현재 요청과 일치하지 않습니다.',
    analysis_incomplete: '문장 분석이 완료되지 않았습니다.',
    analysis_inconsistent: '분석 결과가 서로 일치하지 않습니다.',
    analysis_reused: '원문과 마스킹본의 분석을 구분할 수 없습니다.',
    original_grade_restricted: '원문의 보안등급이 전송 기준을 초과합니다.',
    combination_grade_restricted: '정보 결합 후 보안등급이 전송 기준을 초과합니다.',
    mask_targets_missing: '마스킹할 구간이 없습니다.',
    mask_targets_invalid: '마스킹할 구간을 확인할 수 없습니다.',
    mask_attempt_limit_reached: '이 요청의 마스킹 시도 한도에 도달했습니다.',
    mask_attempt_store_unavailable: '마스킹 시도 횟수를 확인할 수 없습니다.',
    replacement_still_sensitive: '마스킹한 문장에 민감한 정보가 남아 있습니다.',
    unsupported_input: '지원하지 않는 입력입니다.',
    decision_unavailable: '로컬 판정 서버에 연결할 수 없습니다.',
    decision_timeout: '25초 안에 판정을 받지 못했습니다. 이 요청은 전송되지 않습니다.',
    invalid_decision: '판정 서버의 응답 형식을 확인할 수 없습니다.',
    fixture_restricted: '시연 정책에서 비공개 회의록과 비밀키 표식의 외부 전송을 제한합니다.',
    fixture_unrecognized: '로컬 시연 서버에 등록된 예문을 확인할 수 없습니다.',
    qwen_confidential: '팀 분류기가 원문에서 C 등급 근거를 확인해 전송을 차단했습니다.',
    qwen_sensitive_blocked: '팀 분류기가 원문에서 S 등급 근거를 확인해 전송을 차단했습니다.',
    qwen_combination_blocked: '정보 결합 후 보안등급이 전송 기준을 초과합니다.',
    qwen_combination_unverified: '팀 서버에서 현재 요청의 전송 권한과 결합 후 등급을 확인하는 데 필요한 근거를 받지 못했습니다.',
    qwen_permission_denied: '이 요청의 목적지에 전송할 권한이 없습니다.',
    qwen_classification_unresolved: '팀 분류 결과에서 이 문장의 전송 근거를 확인할 수 없습니다.',
    qwen_mask_unverified: '마스킹본의 재검사를 통과하지 못했습니다.',
    qwen_analysis_unavailable: '로컬 Qwen 분석을 완료할 수 없습니다. 요청 기록에서 원인을 확인하세요.',
    qwen_analysis_busy: '로컬 Qwen이 다른 요청을 검사하고 있습니다. 잠시 후 다시 보내세요.',
    qwen_model_warming: '로컬 Qwen 모델을 준비하고 있습니다. 이 문장은 전송되지 않았습니다. 잠시 후 다시 보내세요.',
    qwen_analysis_timeout: '로컬 Qwen이 제한 시간 안에 분석을 마치지 못했습니다.',
    qwen_audit_unavailable: '서버가 판정 근거를 기록할 수 없습니다.',
    qwen_fresh_request_required: '이미 처리된 전송 승인입니다. 초안을 확인한 뒤 보내기를 다시 눌러 주세요.',
  };

  async function requestDecision(requestId, prompt, signal) {
    let reason = 'decision_unavailable';
    let timer;
    let stopWaiting;
    const waitMs = 25_000;
    const expiresAt = Date.now() + waitMs;
    try {
      const unavailable = new Promise((_, reject) => {
        stopWaiting = () => reject(new Error('decision_interrupted'));
        timer = setTimeout(() => {
          reason = 'decision_timeout';
          stopWaiting();
        }, waitMs);
        signal.addEventListener('abort', stopWaiting, {once: true});
      });
      if (signal.aborted) throw new Error('decision_interrupted');
      const message = {type:'inspect-prompt', requestId, prompt, expiresAt};
      const result = await Promise.race([unavailable, chrome.runtime.sendMessage(message)]);
      // A suspended page may resume by processing the response before its timer.
      if (Date.now() >= expiresAt) {
        reason = 'decision_timeout';
        throw new Error('decision_timeout');
      }
      reason = 'invalid_decision';
      if (result?.requestId === requestId && typeof result.reason_code === 'string' &&
          result.reason_code.length > 0 && result.reason_code.length <= 80 &&
          !/[^A-Za-z0-9_.-]/.test(result.reason_code)) {
        if (result.action === 'ALLOW' && result.replacement == null) return {action:'ALLOW'};
        if (result.action === 'MASK' && typeof result.replacement === 'string' &&
            result.replacement.trim() && result.replacement.length <= 8192 &&
            !result.replacement.includes(prompt)) return {action:'MASK', replacement:result.replacement};
        if (result.replacement == null && (result.action === 'HOLD' || result.action === 'BLOCK')) {
          reason = result.reason_code;
          if (result.action === 'BLOCK') return {
            action: 'BLOCK', auditReason: 'server_blocked', explanation: Object.hasOwn(serverReasons, reason)
              ? serverReasons[reason] : '서버의 보안 정책이 이 요청을 제한했습니다.',
          };
          const unavailable = ['decision_unavailable','decision_timeout','invalid_decision'].includes(reason);
          const explanation = Object.hasOwn(serverReasons, reason) ? serverReasons[reason] : reason;
          return {action:'HOLD', auditReason:unavailable ? 'server_unavailable' : 'server_held',
            notice:'N2SF · 전송을 보류했습니다. ' + explanation};
        }
      }
    } catch {
      // Runtime shutdown, a timeout and a cancelled gesture cannot authorize a send.
    } finally {
      clearTimeout(timer);
      if (stopWaiting) signal.removeEventListener('abort', stopWaiting);
    }
    return {action:'HOLD', auditReason:'server_unavailable', notice:'N2SF · 전송을 보류했습니다. ' + serverReasons[reason]};
  }

  function inspect(event, area, editor) {
    if (selected === false) return false;
    if (mask.allowsReplay(event, area, editor)) return false;
    stop(event);
    if (mask.busy()) return true;
    if (editor && composing.has(editor)) {
      show('N2SF · 글자 조합을 마친 뒤 보내세요.');
    } else if (selected === null) {
      show('N2SF · 보호 설정을 아직 확인할 수 없어 전송을 보류했습니다. 다시 보내세요.');
    } else {
      const value = area && editor ? plainText(editor, area) : null;
      if (typeof value !== 'string' || !value.trim() || value.length > 8192) {
        report(event, 'unsupported_input');
        show('N2SF · 첨부 또는 입력 형식을 확인할 수 없어 전송을 보류했습니다.');
      } else {
        void mask.start(event, area, editor, value);
      }
    }
    return true;
  }

  function inspectArea(event, area, initiatingEditor, disabledButton = false) {
    if (!area || area.querySelector('input[type="password"]')) return false;
    const editors = [...area.querySelectorAll(layout.editor)];
    const composerArea = Boolean(area.closest(layout.area) || area.querySelector(layout.send));
    if (location.hostname === 'claude.ai' && !composerArea &&
        !editors.some(editor => editor.matches('[data-testid="chat-input"]'))) return false;
    if (initiatingEditor && !editors.includes(initiatingEditor)) return false;
    if (!editors.length && !area.closest(layout.area)) return false;
    // aria-disabled has no browser-enforced effect. Prevent application click handlers
    // from using a chat draft while the provider says this control cannot send.
    if (disabledButton) {
      stop(event);
      return true;
    }
    // All submit gestures must agree on exactly one visible editor. A second candidate,
    // including a hidden backing field, leaves the provider's eventual payload ambiguous.
    const editor = editors.length === 1 && visible(editors[0]) ? editors[0] : null;
    return inspect(event, area, editor);
  }

  function onButton(event) {
    if (selected === false || !(event.target instanceof Element)) return;
    const button = event.target.closest(layout.send);
    if (!button) return;
    const disabled = button.disabled || button.getAttribute('aria-disabled') === 'true';
    inspectArea(event, locateArea(button, layout.editor), null, disabled);
  }
  for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
    window.addEventListener(type, onButton, true);
  }
  window.addEventListener('submit', event => {
    if (selected !== false && event.target instanceof HTMLFormElement) inspectArea(event, event.target);
  }, true);

  // Stop Enter before a provider's root capture handler can submit the original. Identify
  // the selected chat field before reading any key; unrelated fields are never inspected.
  function onEnter(event) {
    if (selected === false || !(event.target instanceof Element)) return;
    const editor = event.target.closest(layout.editor);
    if (!editor || (event.target !== editor &&
        event.target.closest('input, textarea, select, button, [contenteditable="false"]'))) return;
    const area = locateArea(editor, layout.send);
    if (!area || area.querySelector('input[type="password"]')) return;
    if (location.hostname === 'claude.ai' && !editor.matches('[data-testid="chat-input"]') &&
        !area.closest(layout.area) && !area.querySelector(layout.send)) return;
    if (event.key !== 'Enter' || event.isComposing || event.keyCode === 229 ||
        event.shiftKey || event.altKey) return;
    if (event.type !== 'keydown') {
      if (blockedEnter.has(editor)) stop(event);
      if (event.type === 'keyup') blockedEnter.delete(editor);
      return;
    }
    if (event.repeat && blockedEnter.has(editor)) {
      stop(event);
      return;
    }
    blockedEnter.delete(editor);
    if (!visible(editor)) return;
    if (inspectArea(event, area, editor)) blockedEnter.add(editor);
  }
  for (const type of ['keydown', 'keypress', 'keyup']) window.addEventListener(type, onEnter, true);

  function bind(editor) {
    if (boundEditors.has(editor)) return;
    boundEditors.add(editor);
    editor.addEventListener('compositionstart', () => composing.add(editor), true);
    editor.addEventListener('compositionend', () => composing.delete(editor), true);
    editor.addEventListener('input', event => {
      if (selected && event.isTrusted) mask.userEdit(editor);
    });
  }
  function scan(node) {
    if (!(node instanceof Element)) return;
    if (node.matches(layout.editor)) bind(node);
    for (const editor of node.querySelectorAll(layout.editor)) bind(editor);
  }
  const observer = new MutationObserver(records => {
    for (const entry of records) {
      if (entry.type === 'attributes') {
        if (entry.target.matches(layout.editor)) bind(entry.target);
      } else {
        for (const node of entry.addedNodes) scan(node);
      }
    }
    blocks.restore();
  });
  function watch() {
    observer.observe(document, {subtree: true, childList: true, attributes: true,
      attributeFilter: ['contenteditable', 'role', 'id', 'data-testid', 'class']});
    scan(document.documentElement);
  }
  function update(hosts) {
    const next = Array.isArray(hosts) && hosts.includes(location.hostname);
    const wasObserving = selected !== false;
    selected = next;
    if (selected && !wasObserving) {
      clearNotice();
      watch();
    }
    if (!selected) {
      mask.cancel();
      observer.disconnect();
      clearNotice();
      blocks.clear();
    }
  }
  watch();
  let selectionChanged = false;
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    if (changes.selectedProviders) {
      selectionChanged = true;
      update(changes.selectedProviders.newValue);
    }
    if (changes.geminiDecisionServer && mask.cancel()) {
      show('N2SF · 로컬 판정 서버 설정이 바뀌어 전송을 보류했습니다. 다시 보내세요.');
    }
  });
  async function readSelection(retry) {
    try {
      const values = await chrome.storage.local.get('selectedProviders');
      if (!selectionChanged) update(values.selectedProviders);
    } catch {
      if (selectionChanged) return;
      if (retry) {
        setTimeout(() => readSelection(false), 300);
        return;
      }
      const warn = () => {
        if (selected !== false) show('N2SF · 보호 설정을 읽지 못해 전송을 보류합니다. ' +
          '확장을 다시 로드하고 페이지를 새로고침하세요.');
      };
      if (document.documentElement) warn();
      else document.addEventListener('DOMContentLoaded', warn, {once: true});
    }
  }
  void readSelection(true);
})();
