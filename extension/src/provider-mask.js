// This module runs in the isolated world of the selected top-level chat site.
globalThis.createN2sfMaskSender = function ({layout, enabled, plainText, visible, locateArea, show}) {
  let pending = null;
  const unconfirmedEditors = new WeakSet();
  const unconfirmedAreas = new WeakSet();
  const held = 'N2SF · 채팅창에서 마스킹 반영을 확인할 수 없어 전송을 보류했습니다.';

  function cancel() {
    if (!pending) return;
    const job = pending;
    pending = null;
    job.events.abort();
  }

  function sameEditor(job) {
    const {area, editor} = job;
    if (pending !== job || !enabled() || location.href !== job.url ||
        document.visibilityState !== 'visible' || !document.hasFocus() ||
        !area.isConnected || !editor.isConnected || area.querySelector('input[type="password"]')) {
      return false;
    }
    const editors = area.querySelectorAll(layout.editor);
    return editors.length === 1 && editors[0] === editor && visible(editor);
  }

  function readyButton(area) {
    const buttons = area.querySelectorAll(layout.send);
    if (buttons.length > 1) throw new Error('ambiguous_send_control');
    const button = buttons[0];
    if (!button || !visible(button) || button.disabled ||
        button.getAttribute('aria-disabled') === 'true') return null;
    if (locateArea(button, layout.editor) !== area) throw new Error('different_composer');
    return button;
  }

  function ownsDraft(job, value) {
    return sameEditor(job) && document.activeElement === job.editor &&
      plainText(job.editor, job.area) === value;
  }

  // An editing API request alone is insufficient. The browser must emit a trusted input
  // from this editor and the updated text must be visible at the end of its bubble path.
  function nativeEdit(job, from, to) {
    const {editor} = job;
    if (!ownsDraft(job, from) || editor.readOnly || editor.disabled) return false;
    const isTextarea = editor instanceof HTMLTextAreaElement;
    const selection = window.getSelection();
    if (isTextarea) {
      editor.setSelectionRange(0, from.length);
    } else {
      if (!editor.isContentEditable) return false;
      const range = document.createRange();
      range.selectNodeContents(editor);
      selection.removeAllRanges();
      selection.addRange(range);
    }
    const inputType = to ? 'insertReplacementText' : 'deleteContentBackward';
    const before = new InputEvent('beforeinput', {
      bubbles: true, composed: true, cancelable: true, inputType, data: to || null,
    });
    let accepted = false;
    const acknowledge = event => {
      if (event.target === editor && event.isTrusted && !event.isComposing &&
          ownsDraft(job, to)) accepted = true;
    };
    job.editing = true;
    try {
      if (!editor.dispatchEvent(before) || !ownsDraft(job, from)) return false;
      if (isTextarea) {
        if (editor.selectionStart !== 0 || editor.selectionEnd !== from.length) return false;
      } else {
        if (!editor.contains(selection.anchorNode) || !editor.contains(selection.focusNode)) return false;
        const selected = selection.toString();
        if (selected !== from && (from !== '' || !/^[\r\n]*$/.test(selected))) return false;
      }
      window.addEventListener('input', acknowledge);
      document.execCommand(to ? 'insertText' : 'delete', false, to || null);
      return accepted && ownsDraft(job, to);
    } finally {
      job.editing = false;
      window.removeEventListener('input', acknowledge);
    }
  }

  // The provider must react to both edits. An unchanged Send button (e.g. a stale
  // React/editor model) cannot authorize delivery. A provider may swap Send for its
  // microphone when empty; on return the button must belong to the same live composer.
  function waitForReady(job, draft, ready) {
    return new Promise((resolve, reject) => {
      let frame;
      const signal = job.events.signal;
      const fail = () => finish(new Error('send_state_unconfirmed'));
      const timer = setTimeout(fail, 900);
      function finish(error, button) {
        clearTimeout(timer);
        cancelAnimationFrame(frame);
        signal.removeEventListener('abort', fail);
        if (error) reject(error);
        else resolve(button);
      }
      function check() {
        try {
          if (!ownsDraft(job, draft)) return fail();
          const button = readyButton(job.area);
          if (Boolean(button) === ready) return finish(null, button);
          frame = requestAnimationFrame(check);
        } catch (error) {
          finish(error);
        }
      }
      signal.addEventListener('abort', fail, {once: true});
      frame = requestAnimationFrame(check);
    });
  }

  async function start(event, area, editor, original, replacement) {
    // A script can call requestSubmit() during user activation from an unrelated control.
    // Only a completed click on the recognized send button or Enter in the editor commits.
    if (event.type === 'submit') {
      show('N2SF · 자동 마스킹하려면 채팅창에서 직접 보내기를 누르세요.');
      return;
    }
    if (event.type !== 'click' && event.type !== 'keydown') return;
    if (!event.isTrusted || !navigator.userActivation.isActive) {
      show('N2SF · 자동 마스킹하려면 채팅창에서 직접 보내기를 누르세요.');
      return;
    }
    const job = {area, editor, url: location.href, events: new AbortController(), editing: false};
    pending = job;
    let cleared = false;
    let attemptedInsert = false;
    try {
      if (!sameEditor(job) || globalThis.n2sfPromptPolicy.assess(replacement).action !== 'ALLOW') {
        throw new Error('unsupported_editor');
      }
      const initialButton = readyButton(area);
      if (!initialButton || (event.type === 'click' && event.target.closest(layout.send) !== initialButton)) {
        throw new Error('unconfirmed_send_control');
      }
      const options = {signal: job.events.signal};
      for (const type of ['pagehide', 'hashchange', 'popstate', 'blur']) {
        window.addEventListener(type, cancel, options);
      }
      window.navigation?.addEventListener('currententrychange', cancel, options);
      document.addEventListener('visibilitychange', cancel, options);
      editor.addEventListener('compositionstart', cancel, options);
      editor.addEventListener('focusout', cancel, options);
      const onDraftChange = () => { if (!job.editing) cancel(); };
      editor.addEventListener('beforeinput', onDraftChange, options);
      editor.addEventListener('input', onDraftChange, options);
      editor.focus({preventScroll: true});
      // Mark uncertainty before beforeinput handlers can change the visible draft.
      unconfirmedEditors.add(editor);
      unconfirmedAreas.add(area);
      if (!nativeEdit(job, original, '')) throw new Error('clear_not_applied');
      cleared = true;
      await waitForReady(job, '', false);
      attemptedInsert = true;
      if (!nativeEdit(job, '', replacement)) throw new Error('mask_not_applied');
      const button = await waitForReady(job, replacement, true);
      if (!ownsDraft(job, replacement) || readyButton(area) !== button ||
          globalThis.n2sfPromptPolicy.assess(plainText(editor, area)).action !== 'ALLOW') {
        throw new Error('draft_changed');
      }
      unconfirmedEditors.delete(editor);
      unconfirmedAreas.delete(area);
      cancel();
      button.click();
      show('N2SF · 공유 코드를 [마스킹됨]으로 바꿔 전송을 요청했습니다.');
      return true;
    } catch {
      if (pending !== job) return;
      // If a model ignored the clear, leave a masked draft only while it is still
      // our empty edit. Never overwrite intervening user input or retry a rejected insert.
      try {
        if (cleared && !attemptedInsert && ownsDraft(job, '')) nativeEdit(job, '', replacement);
      } catch {
        // A page can dispose its editor while the masked preview is being applied.
      }
      if (pending === job) cancel();
      show(held);
    }
  }

  return {
    start, cancel,
    busy: () => Boolean(pending),
    unconfirmed: (area, editor) => unconfirmedAreas.has(area) || unconfirmedEditors.has(editor),
    userEdit(editor) {
      if (pending?.editing) return;
      unconfirmedEditors.delete(editor);
      const area = locateArea(editor, layout.send);
      if (area) unconfirmedAreas.delete(area);
    },
  };
};
