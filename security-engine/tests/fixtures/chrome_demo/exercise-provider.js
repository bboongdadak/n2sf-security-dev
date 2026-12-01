// A synthetic provider submits its own draft model, never a fresh read of the DOM.
const templates = {
  'chatgpt.com': `<form><textarea id="prompt-textarea"></textarea>
    <button type="submit" data-testid="send-button">Send</button></form>`,
  'claude.ai': `<form><div role="textbox" data-testid="chat-input" class="tiptap ProseMirror"
    contenteditable="true"><p></p></div><button type="submit" aria-label="Send message">Send</button></form>`,
  'gemini.google.com': `<div class="input-area-container"><rich-textarea><div class="ql-editor"
    contenteditable="true"><p></p></div></rich-textarea><button type="button" class="send-button"
    aria-label="Send message">Send</button></div>`,
};
const main = document.querySelector('main');
main.innerHTML = templates[location.hostname];
let editor = main.querySelector('textarea, [contenteditable]');
editor.style.minHeight = '2em';
let sendButton = main.querySelector('button');
const requests = [];
const raw = '공유 코드 DEMO-1234';
const masked = '공유 코드 [마스킹됨]';
const approved = '새빛 프로젝트의 공개 일정은 12월 20일입니다.';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
let model = '';
let editMode = 'normal';
let step = 'account';

function contents(node) {
  return node instanceof HTMLTextAreaElement ? node.value : node.textContent;
}
function setContents(node, text) {
  if (node instanceof HTMLTextAreaElement) node.value = text;
  else {
    const paragraph = document.createElement('p');
    paragraph.textContent = text;
    node.replaceChildren(paragraph);
  }
}
function commit(text) {
  // Availability follows only the provider's committed state. Providers can rerender
  // their action control instead of mutating the button the user originally pressed.
  model = text;
  if (location.hostname === 'gemini.google.com') {
    const nextButton = sendButton.cloneNode(true);
    sendButton.replaceWith(nextButton);
    sendButton = nextButton;
  }
  if (location.hostname === 'claude.ai') {
    sendButton.setAttribute('aria-disabled', String(!text));
  } else {
    sendButton.disabled = !text;
  }
}
commit('');
main.addEventListener('beforeinput', event => {
  if (event.target === editor && editMode === 'cancel') event.preventDefault();
});
main.addEventListener('input', event => {
  if (event.target !== editor) return;
  const next = contents(editor);
  // These fixture editors accept an automatic replacement only through Chromium's
  // native edit. A fabricated input event over a changed DOM leaves the old model.
  if (next === masked && !event.isTrusted) return;
  if (event.isTrusted && (editMode === 'ignore-all' || (next === masked && editMode === 'ignore-mask'))) {
    return;
  }
  if (editMode === 'rerender' && next === masked) {
    // A framework can replace a stale editor and restore its previous backing state.
    const fresh = editor.cloneNode(false);
    setContents(fresh, model);
    editor.replaceWith(fresh);
    editor = fresh;
    return;
  }
  if (event.isTrusted && editMode === 'delayed') {
    setTimeout(() => commit(next), next === masked ? 280 : 80);
  } else {
    queueMicrotask(() => commit(next));
  }
  if (event.isTrusted && editMode === 'blur' && next === '') {
    queueMicrotask(() => document.querySelector('#account input').focus());
  }
});
async function draft(text) {
  editor.focus();
  setContents(editor, text);
  editor.dispatchEvent(new InputEvent('input', {bubbles:true, inputType:'insertText', data:text}));
  await Promise.resolve();
  if (model !== text) throw new Error('provider draft did not update');
}
function receive(event) {
  event.preventDefault();
  requests.push(fetch('/send', {method:'POST', body:model}));
}
main.querySelector('form')?.addEventListener('submit', receive);
main.addEventListener('click', event => {
  if (sendButton.type === 'button' && event.target === sendButton) receive(event);
});
main.addEventListener('keydown', event => {
  if (event.target === editor && event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    receive(event);
  }
}, true);
function assertNotice(phrase) {
  const notice = document.querySelector('[data-n2sf-composer-notice][role="alert"]');
  if (!notice?.textContent.includes(phrase)) throw new Error('missing guard notice');
}
async function attempt(text, method, allowed) {
  await draft(text);
  const count = requests.length;
  if (method === 'enter') {
    editor.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter', bubbles:true, cancelable:true}));
  } else {
    sendButton.click();
  }
  if (requests.length !== count + Number(allowed)) throw new Error('unexpected send');
  if (allowed && !(await requests[count]).ok) throw new Error('receiver failed');
  if (contents(editor) !== text) throw new Error('unexpected change to draft');
}

// The test popup dispatches a real mouse sequence or Enter in response to each marker.
// An unrelated control invoking requestSubmit() must never grant permission to send chat.
const formButton = document.createElement('button');
formButton.textContent = 'Submit chat form';
formButton.addEventListener('click', () => main.querySelector('form').requestSubmit());
document.body.append(formButton);
async function trustedAttempt(mode, index) {
  const texts = {'disabled-approved':approved, approved, blocked:'훈련용 -----BEGIN PRIVATE KEY-----',
    held:'미분류 문장'};
  const text = texts[mode] || raw;
  await draft(text);
  editMode = mode;
  const disabled = mode === 'disabled-raw' || mode === 'disabled-approved';
  if (disabled) sendButton.setAttribute('aria-disabled', 'true');
  // The provider adapter must wait for input listeners to adopt the replacement.
  const previous = requests.length;
  let method = location.hostname === 'gemini.google.com' && !disabled ? 'enter' : 'click';
  if (mode === 'unrelated') method = 'submit';
  const control = method === 'submit' ? formButton : sendButton;
  const bounds = control.getBoundingClientRect();
  const marker = 'gesture-' + [index, method, Math.round(bounds.x + bounds.width / 2),
    Math.round(bounds.y + bounds.height / 2)].join('-');
  const finished = new Promise(resolve => {
    window.addEventListener('n2sf-fixture-gesture-finished', resolve, {once:true});
  });
  document.title = marker;
  await finished;
  const allowed = mode === 'normal' || mode === 'delayed' || mode === 'approved';
  if (allowed) {
    const deadline = Date.now() + 2000;
    while (requests.length === previous && Date.now() < deadline) await pause(15);
    if (requests.length !== previous + 1 || !(await requests[previous]).ok ||
        model !== (mode === 'approved' ? approved : masked)) {
      throw new Error('missing or stale masked submission');
    }
  }
  // Capture keyup/click/submit duplicates or a queued send after a cancelled edit.
  const ignored = mode === 'ignore-all' || mode === 'ignore-mask';
  await pause(ignored ? 1300 : 180);
  if (requests.length !== previous + Number(allowed)) throw new Error('unexpected receipt');
  if ((disabled || mode === 'unrelated') && (model !== text || contents(editor) !== text)) {
    throw new Error('draft changed without a send gesture');
  }
  if (disabled) sendButton.removeAttribute('aria-disabled');
  editMode = 'normal';
}
async function checkActive() {
  let accountSubmitted = false;
  document.querySelector('#account').addEventListener('submit', event => {
    event.preventDefault();
    accountSubmitted = true;
  });
  document.querySelector('#account input').value = 'fixture@example.invalid';
  document.querySelector('#account button').click();
  if (!accountSubmitted) throw new Error('unrelated form blocked');
  step = 'editing';
  for (const options of [{key:'x'}, {key:'Enter', shiftKey:true}, {key:'Enter', isComposing:true}]) {
    if (!editor.dispatchEvent(new KeyboardEvent('keydown', {bubbles:true, cancelable:true, ...options})) ||
        requests.length || document.querySelector('[data-n2sf-composer-notice]')) {
      throw new Error('ordinary edit interrupted');
    }
  }
  step = 'block';
  await attempt('훈련용 -----BEGIN PRIVATE KEY-----', 'click', false);
  assertNotice('차단');
  step = 'hold';
  await attempt('미분류 문장', 'enter', false);
  assertNotice('보류');
  step = 'attachment';
  const attachment = document.createElement('span');
  attachment.setAttribute('data-testid', 'attachment-chip');
  sendButton.insertAdjacentElement('beforebegin', attachment);
  await attempt(approved, 'click', false);
  assertNotice('첨부');
  attachment.remove();
  step = 'public';
  await trustedAttempt('approved', 20);
  await trustedAttempt('blocked', 21);
  await trustedAttempt('held', 22);
  step = 'untrusted';
  await attempt(raw, 'click', false);
  const modes = ['normal', 'delayed', 'disabled-raw', 'disabled-approved'];
  if (main.querySelector('form')) modes.push('unrelated');
  modes.push('ignore-all', 'ignore-mask', 'cancel', 'rerender', 'blur');
  for (const [index, mode] of modes.entries()) {
    step = mode;
    await trustedAttempt(mode, index);
  }
  document.title = 'provider-protected';
}
window.addEventListener('load', () => {
  setTimeout(() => checkActive().catch(() => { document.title = 'provider-failed-' + step; }), 100);
});
window.addEventListener('hashchange', async () => {
  if (location.hash !== '#off') return;
  try {
    await attempt(raw, 'click', true);
    document.title = 'provider-released';
  } catch {
    document.title = 'provider-failed-release';
  }
});
