(() => {
  const layouts = {
    'chatgpt.com': {
      editor: 'textarea#prompt-textarea, [contenteditable="true"]#prompt-textarea',
      send: 'button[data-testid="send-button"], button#composer-submit-button[aria-label="Send prompt"]',
      area: '[data-type="unified-composer"], [data-testid="composer"]',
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
  const mask = globalThis.createN2sfMaskSender({
    layout, enabled: () => selected === true, plainText, visible, locateArea, show,
  });
  const preview = [
    '[data-testid="attachment-preview"]', '[data-testid="file-preview"]',
    '[data-testid="attachment-chip"]', '[data-testid^="file-thumbnail"]',
    '.attachment-preview', '.attachment-chip', '.file-preview',
    '[aria-label^="Remove attachment" i]', '[aria-label^="Remove file" i]',
    '[aria-label="첨부파일 삭제"]', '[aria-label="첨부파일 제거"]',
  ].join(',');

  function show(message) {
    if (notice?.isConnected && notice.textContent === message) return;
    notice?.remove();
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
  function report(event, reason) {
    if (!event.isTrusted || (event.type !== 'click' &&
        (event.type !== 'keydown' || event.repeat))) return;
    void chrome.runtime.sendMessage({type:'browser-decision', reason}).catch(() => {});
  }

  function inspect(event, area, editor) {
    if (selected === false) return false;
    if (mask.busy()) {
      stop(event);
      return true;
    }
    let message;
    if (editor && composing.has(editor)) {
      message = 'N2SF · 글자 조합을 마친 뒤 보내세요.';
    } else if (selected === null) {
      message = 'N2SF · 보호 설정 확인 중입니다. 잠시 후 다시 보내세요.';
    } else {
      const value = area && editor ? plainText(editor, area) : null;
      const result = globalThis.n2sfPromptPolicy.assess(value);
      if (result.action === 'ALLOW' && mask.unconfirmed(area, editor)) {
        report(event, 'mask_unconfirmed');
        message = 'N2SF · 입력창의 마스킹 반영을 확인할 수 없어 전송을 보류했습니다. 문장을 다시 편집하세요.';
      } else if (result.action === 'ALLOW') {
        report(event, 'public_approved');
        notice?.remove();
        return false;
      } else if (result.action === 'MASK') {
        stop(event);
        void mask.start(event, area, editor, value, result.replacement).then(applied => {
          report(event, applied ? 'shared_code' : 'mask_unconfirmed');
        });
        return true;
      } else if (result.action === 'BLOCK') {
        report(event, 'restricted_key');
        message = 'N2SF · 비밀키 표식이 있어 전송을 차단했습니다.';
      } else {
        report(event, value === null ? 'unsupported_input' : 'public_unconfirmed');
        message = value === null ? 'N2SF · 첨부 또는 입력 형식을 확인할 수 없어 전송을 보류했습니다.' :
          'N2SF · 시연 정책에서 공개 승인을 확인할 수 없어 전송을 보류했습니다.';
      }
    }
    stop(event);
    show(message);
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
      notice?.remove();
      watch();
    }
    if (!selected) {
      mask.cancel();
      observer.disconnect();
      notice?.remove();
    }
  }
  watch();
  let selectionChanged = false;
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.selectedProviders) {
      selectionChanged = true;
      update(changes.selectedProviders.newValue);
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
      update([]);
      const warn = () => {
        if (!selectionChanged) show('N2SF · 보호 설정을 읽지 못해 이 탭의 전송 검사가 꺼졌습니다. ' +
          '확장을 다시 로드하고 페이지를 새로고침하세요.');
      };
      if (document.documentElement) warn();
      else document.addEventListener('DOMContentLoaded', warn, {once: true});
    }
  }
  void readSelection(true);
})();
