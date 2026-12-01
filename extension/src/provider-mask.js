// This module runs in the isolated world of the selected top-level chat site.
globalThis.createN2sfMaskSender = function ({layout, enabled, plainText, visible, locateArea, show, clearNotice, showBlock, requestDecision, report}) {
  let pending = null;
  let replay = null;
  const unconfirmedEditors = new WeakSet();
  const unconfirmedAreas = new WeakSet();
  const held = 'N2SF · 채팅창에서 마스킹 반영을 확인할 수 없어 전송을 보류했습니다.';

  function cancel(reason = 'composer_interrupted') {
    // A site can move focus or navigate inside the approved click handler itself.
    // Its released click must still be recorded as a send request.
    if (!pending || (replay?.job === pending && replay.clicked)) return false;
    const job = pending;
    pending = null;
    job.record(reason);
    job.events.abort();
    return true;
  }

  function sameEditor(job) {
    const {area, editor} = job;
    if (pending !== job || !enabled() || location.href !== job.url ||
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

  function canFocusForMask(editor) {
    const active = document.activeElement;
    return document.visibilityState === 'visible' && document.hasFocus() &&
      (active === editor || active == null || active === document.body || active === document.documentElement);
  }

  function matchesDraft(job, value) {
    return sameEditor(job) && plainText(job.editor, job.area) === value;
  }

  function ownsDraft(job, value) {
    return document.activeElement === job.editor && matchesDraft(job, value);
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
  function runMaskStep(job, draft, ready, apply) {
    return new Promise((resolve, reject) => {
      let frame;
      let timer;
      const watching = new AbortController();
      const options = {signal: watching.signal};
      const signal = job.events.signal;
      const fail = () => finish(new Error('send_state_unconfirmed'));
      function finish(error) {
        watching.abort();
        clearTimeout(timer);
        if (frame != null) cancelAnimationFrame(frame);
        signal.removeEventListener('abort', fail);
        if (error) reject(error);
        else resolve();
      }
      function check() {
        if (watching.signal.aborted) return;
        if (frame != null) cancelAnimationFrame(frame);
        frame = undefined;
        try {
          if (!matchesDraft(job, draft)) return fail();
          // Native edits act on the focused field. Park this step while the user
          // is elsewhere; the 900 ms limit measures the site's response to an edit.
          if (!canFocusForMask(job.editor)) {
            clearTimeout(timer);
            timer = undefined;
            return;
          }
          if (document.activeElement !== job.editor) job.editor.focus({preventScroll: true});
          if (!ownsDraft(job, draft)) return fail();
          const button = readyButton(job.area);
          if (Boolean(button) === ready) {
            // Act in the same turn as the check; a focus event can occur across an await.
            apply(button);
            return finish();
          }
          if (timer === undefined) {
            timer = setTimeout(() => canFocusForMask(job.editor) ? fail() : check(), 900);
          }
          frame = requestAnimationFrame(check);
        } catch (error) {
          finish(error);
        }
      }
      // Focusout can fire before the next field takes focus. Read the settled
      // activeElement before deciding whether the original editor can be used.
      const focusChanged = () => { void Promise.resolve().then(check); };
      for (const type of ['focus', 'blur']) window.addEventListener(type, focusChanged, options);
      for (const type of ['visibilitychange', 'focusin', 'focusout']) {
        document.addEventListener(type, focusChanged, options);
      }
      signal.addEventListener('abort', fail, {once: true});
      check();
    });
  }

  // Grant only the synchronous click for this approved draft and its native form submit.
  function allowsReplay(event, area, editor) {
    const pass = replay;
    if (!pass || area !== pass.job.area || editor !== pass.job.editor) return false;
    try {
      if (!matchesDraft(pass.job, pass.text) || readyButton(area) !== pass.button) return false;
    } catch {
      return false;
    }
    if (event.type === 'click' && !event.isTrusted && !pass.clicked && event.target === pass.button) {
      pass.clicked = true;
      return true;
    }
    if (event.type === 'submit' && pass.clicked && !pass.submitted &&
        event.target === area && event.submitter === pass.button) {
      pass.submitted = true;
      return true;
    }
    return false;
  }

  function sendApproved(job, text, button) {
    const pass = {job, text, button, clicked: false, submitted: false};
    replay = pass;
    try {
      button.click();
      return pass.clicked;
    } finally {
      replay = null;
    }
  }

  async function start(event, area, editor, original) {
    // A script can call requestSubmit() during user activation from an unrelated control.
    // Only a completed click on the recognized send button or Enter in the editor commits.
    if (event.type !== 'submit' && event.type !== 'click' && event.type !== 'keydown') return;
    if (event.type === 'submit' || !event.isTrusted || !navigator.userActivation.isActive) {
      show('N2SF · 채팅창에서 직접 보내기를 누르세요.');
      return;
    }
    let decisionRequestId;
    let reported = false;
    const job = {
      area, editor, url: location.href, events: new AbortController(), editing: false,
      record(reason) {
        if (reported) return;
        reported = true;
        report(event, reason, decisionRequestId);
      },
    };
    pending = job;
    let cleared = false;
    let attemptedInsert = false;
    let replacement;
    try {
      if (!sameEditor(job)) throw new Error('unsupported_editor');
      const initialButton = readyButton(area);
      if (!initialButton || (event.type === 'click' && event.target.closest(layout.send) !== initialButton)) {
        throw new Error('unconfirmed_send_control');
      }
      const options = {signal: job.events.signal};
      const interrupt = reason => {
        if (reported || pending !== job || !cancel(reason)) return;
        show(reason === 'draft_changed'
          ? 'N2SF · 검사 중 초안이 수정되어 전송을 보류했습니다.'
          : 'N2SF · 검사 중 대화 페이지가 바뀌어 전송을 보류했습니다.');
      };
      const onComposerChange = () => interrupt('composer_interrupted');
      const onDraftChange = () => { if (!job.editing) interrupt('draft_changed'); };
      for (const type of ['pagehide', 'hashchange', 'popstate']) {
        window.addEventListener(type, onComposerChange, options);
      }
      window.navigation?.addEventListener('currententrychange', onComposerChange, options);
      editor.addEventListener('compositionstart', onDraftChange, options);
      editor.addEventListener('beforeinput', onDraftChange, options);
      editor.addEventListener('input', onDraftChange, options);
      editor.focus({preventScroll: true});
      if (!ownsDraft(job, original)) throw new Error('draft_changed');
      decisionRequestId = crypto.randomUUID();
      clearNotice();
      const result = await requestDecision(decisionRequestId, original, job.events.signal);
      if (pending !== job) return;
      if (sameEditor(job)) {
        const currentText = plainText(editor, area);
        if (typeof currentText === 'string' && currentText !== original) {
          interrupt('draft_changed');
          return;
        }
      }
      const sendButton = readyButton(area);
      if (!matchesDraft(job, original) || !sendButton) {
        throw new Error('draft_changed');
      }
      if (result.action === 'BLOCK') {
        job.record(result.auditReason);
        clearNotice();
        showBlock(area, result.explanation);
        return;
      }
      if (result.action === 'HOLD') {
        show(result.notice);
        return job.record(result.auditReason);
      }
      if (result.action === 'ALLOW') {
        if (unconfirmedEditors.has(editor) || unconfirmedAreas.has(area)) throw new Error('draft_unconfirmed');
        if (!sendApproved(job, original, sendButton)) throw new Error('send_not_confirmed');
        show('N2SF · 판정 서버가 허용한 문장의 전송을 요청했습니다.');
        return job.record('server_allowed');
      }
      replacement = result.replacement;
      await runMaskStep(job, original, true, () => {
        // Mark uncertainty before beforeinput handlers can change the visible draft.
        unconfirmedEditors.add(editor);
        unconfirmedAreas.add(area);
        if (!nativeEdit(job, original, '')) throw new Error('clear_not_applied');
        cleared = true;
      });
      await runMaskStep(job, '', false, () => {
        attemptedInsert = true;
        if (!nativeEdit(job, '', replacement)) throw new Error('mask_not_applied');
      });
      await runMaskStep(job, replacement, true, button => {
        if (!sendApproved(job, replacement, button)) throw new Error('send_not_confirmed');
        unconfirmedEditors.delete(editor);
        unconfirmedAreas.delete(area);
        clearNotice();
        job.record('server_masked');
      });
    } catch {
      // Once an outcome has been recorded, a presentation failure cannot change it.
      if (pending !== job || reported) return;
      // If a model ignored the clear, leave a masked draft only while it is still
      // our empty edit. Never overwrite intervening user input or retry a rejected insert.
      try {
        if (cleared && !attemptedInsert && canFocusForMask(editor) && ownsDraft(job, '')) {
          nativeEdit(job, '', replacement);
        }
      } catch {
        // A page can dispose its editor while the masked preview is being applied.
      }
      if (!cleared && !unconfirmedEditors.has(editor)) {
        show('N2SF · 요청 당시의 입력창과 전송 상태를 확인할 수 없어 전송을 보류했습니다.');
        return job.record('composer_interrupted');
      }
      show(held);
      return job.record('mask_unconfirmed');
    } finally {
      if (pending === job) {
        pending = null;
        job.events.abort();
      }
    }
  }

  return {
    start, cancel, allowsReplay,
    busy: () => Boolean(pending),
    userEdit(editor) {
      if (pending?.editing) return;
      unconfirmedEditors.delete(editor);
      const area = locateArea(editor, layout.send);
      if (area) unconfirmedAreas.delete(area);
    },
  };
};
