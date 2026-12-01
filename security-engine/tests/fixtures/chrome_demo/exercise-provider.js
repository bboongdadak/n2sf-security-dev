// A synthetic provider submits its own draft model, never a fresh read of the DOM.
const templates = {
  'chatgpt.com': {
    thread:'<div data-fixture-thread data-testid="conversation-turns"></div>',
    composer:`<form data-chatgpt-composer><div data-composer-markdown class="ProseMirror" role="textbox"
      contenteditable="true"><p></p></div><button type="submit" aria-label="보내기">보내기</button></form>`,
    turn:'<section data-testid="conversation-turn-INDEX"><article data-turn="user"><div data-fixture-bubble data-message-author-role="user"></div></article></section>',
  },
  'claude.ai': {
    thread:'<div data-fixture-thread data-testid="conversation"></div>',
    composer:`<form><div role="textbox" data-testid="chat-input" class="tiptap ProseMirror"
      contenteditable="true"><p></p></div><button type="submit" aria-label="Send message">Send</button></form>`,
    turn:'<div data-test-render-count="1"><div data-fixture-bubble data-testid="user-message"></div></div>',
  },
  'gemini.google.com': {
    thread:'<infinite-scroller data-fixture-thread class="chat-history"></infinite-scroller>',
    composer:`<div class="input-area-container"><rich-textarea><div class="ql-editor"
      contenteditable="true"><p></p></div></rich-textarea><button type="button" class="send-button"
      aria-label="Send message">Send</button></div>`,
    turn:'<div class="conversation-container"><user-query><div data-fixture-bubble></div></user-query></div>',
  },
};
const main = document.querySelector('main');
const template = templates[location.hostname];
main.innerHTML = template.thread + template.composer;
// The current chat and a sibling preview may both contain provider-shaped turns.
const preview = document.createElement('div');
preview.setAttribute('role', 'dialog');
preview.setAttribute('data-fixture-decoy', '');
preview.innerHTML = template.turn.replace('INDEX', 'preview');
main.append(preview);
const thread = main.querySelector('[data-fixture-thread]');
let editor = main.querySelector('textarea, [contenteditable]');
editor.style.minHeight = '2em';
let sendButton = main.querySelector('button');
const requests = [];
const raw = '회의 코드 BLUE-1234';
const masked = '회의 코드 [마스킹됨]';
const approved = '공개 자료를 요약해 줘';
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
  // The provider alone creates user turns from its committed draft, just as it sends that draft.
  thread.insertAdjacentHTML('beforeend', template.turn.replace('INDEX', String(requests.length)));
  thread.lastElementChild.querySelector('[data-fixture-bubble]').textContent = model;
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
const blockSelector = '[data-n2sf-block-notice]';
const blockCards = () => [...document.querySelectorAll(blockSelector)];
const nativeBubbles = () => [...thread.querySelectorAll('[data-fixture-bubble]')];
function assertBlockCard(card, blockedText) {
  const inFlow = card && main.contains(card) && card.getBoundingClientRect().height > 0 &&
    getComputedStyle(card).position !== 'fixed' &&
    (card.compareDocumentPosition(editor) & Node.DOCUMENT_POSITION_FOLLOWING);
  if (!inFlow || card.closest('form, [contenteditable], #account, [data-fixture-decoy], [data-testid^="conversation-turn-"], [data-test-render-count], .conversation-container') ||
      card.getAttribute('role') !== 'alert' || !card.textContent.includes('N2SF 차단 사유') ||
      !card.textContent.includes('제한') ||
      card.textContent.includes(blockedText) || document.querySelector('[data-n2sf-composer-notice]')) {
    throw new Error('blocked response not shown safely in the chat flow');
  }
  const latestBubble = nativeBubbles().at(-1);
  if (latestBubble && (!thread.contains(card) ||
      !(latestBubble.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING))) {
    throw new Error('blocked response was inserted before the last provider turn');
  }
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
  const text = mode === 'disabled-approved' ? approved : raw;
  await draft(text);
  editMode = mode;
  const disabled = mode === 'disabled-raw' || mode === 'disabled-approved';
  if (disabled) sendButton.setAttribute('aria-disabled', 'true');
  // The provider adapter must wait for input listeners to adopt the replacement.
  const previous = requests.length;
  const previousBubbles = nativeBubbles().length;
  let method = location.hostname === 'gemini.google.com' && !disabled ? 'enter' : 'click';
  if (mode === 'unrelated') method = 'submit';
  await gesture(index, method);
  const allowed = mode === 'normal' || mode === 'delayed';
  if (allowed) {
    const deadline = Date.now() + 2000;
    while (requests.length === previous && Date.now() < deadline) await pause(15);
    if (requests.length !== previous + 1 || !(await requests[previous]).ok ||
        model !== masked) {
      throw new Error('missing or stale masked submission');
    }
  }
  // Capture keyup/click/submit duplicates or a queued send after a cancelled edit.
  const ignored = mode === 'ignore-all' || mode === 'ignore-mask';
  await pause(ignored ? 1300 : 180);
  if (requests.length !== previous + Number(allowed)) throw new Error('unexpected receipt');
  const bubbles = nativeBubbles();
  if (bubbles.length !== previousBubbles + Number(allowed) ||
      (allowed && bubbles.at(-1).textContent !== masked)) throw new Error('wrong provider bubble');
  if ((disabled || mode === 'unrelated') && (model !== text || contents(editor) !== text)) {
    throw new Error('draft changed without a send gesture');
  }
  if (disabled) sendButton.removeAttribute('aria-disabled');
  editMode = 'normal';
}
async function gesture(index, method) {
  const control = method === 'submit' ? formButton : sendButton;
  control.scrollIntoView({block:'nearest'});
  const bounds = control.getBoundingClientRect();
  const marker = 'gesture-' + [index, method, Math.round(bounds.x + bounds.width / 2),
    Math.round(bounds.y + bounds.height / 2)].join('-');
  const finished = new Promise(resolve => {
    window.addEventListener('n2sf-fixture-gesture-finished', resolve, {once:true});
  });
  document.title = marker;
  await finished;
}
async function checkServer() {
  const suffix = location.hostname === 'gemini.google.com' ? '' : ' 확인';
  const cases = [
    {name:'first-block', input:'훈련용 -----BEGIN PRIVATE KEY-----', block:true},
    {name:'allow', input:'공개 자료를 요약해 줘', approved:'공개 자료를 요약해 줘'},
    {name:'mask', input:'회의 코드 BLUE-1234' + suffix, approved:'회의 코드 [마스킹됨]' + suffix},
    {name:'block', input:'비공개 회의록 전송', block:true},
    {name:'hold', input:'신규 미분류 문장', notice:'보류'},
  ];
  if (location.hostname === 'chatgpt.com') cases.push(
    {name:'changed', input:'편집 중인 회의 안건', edit:'새로 작성한 초안'},
    {name:'timeout', input:'공유 코드 DEMO-5678', notice:'보류', timeout:32000},
  );
  for (const [i, test] of cases.entries()) {
    step = 'server-' + test.name;
    // A previous warning cannot satisfy the assertion for this attempt.
    document.querySelector('[data-n2sf-composer-notice]')?.remove();
    await draft(test.input);
    const count = requests.length;
    const cards = new Set(blockCards());
    const previousBubbles = nativeBubbles().length;
    await gesture(30 + i, location.hostname === 'gemini.google.com' ? 'enter' : 'click');
    if (test.edit) {
      await draft(test.edit);
      await pause(800); // The test decision endpoint replies after 500ms.
    } else {
      const deadline = Date.now() + (test.timeout || 3500);
      const settled = () => test.approved ? requests.length > count :
        test.block ? blockCards().some(card => !cards.has(card)) :
          document.querySelector('[data-n2sf-composer-notice]')?.textContent.includes(test.notice);
      while (Date.now() < deadline && !settled()) await pause(25);
      if (!settled()) throw new Error('Expected decision did not arrive');
    }
    await pause(100);
    if (requests.length !== count + Number(Boolean(test.approved)) ||
        model !== (test.approved || test.edit || test.input) ||
        (test.approved && !(await requests[count]).ok)) {
      throw new Error('Server decision did not control the final draft');
    }
    const newCards = blockCards().filter(card => !cards.has(card));
    if (newCards.length !== Number(Boolean(test.block))) throw new Error('unexpected number of block cards');
    if (test.block) assertBlockCard(newCards[0], test.input);
    if (test.name === 'block') {
      // A provider reconciles its message list while keeping this conversation open.
      const before = blockCards().length;
      newCards[0].remove();
      const until = Date.now() + 1500;
      while (blockCards().length !== before && Date.now() < until) await pause(25);
      if (blockCards().length !== before) throw new Error('missing or duplicate card after rerender');
      assertBlockCard(blockCards().find(card => !cards.has(card)), test.input);
    }
    const bubbles = nativeBubbles();
    if (bubbles.length !== previousBubbles + Number(Boolean(test.approved)) ||
        (test.approved && bubbles.at(-1).textContent !== test.approved)) {
      throw new Error('wrong native outgoing message');
    }
    if (test.name === 'mask' && (thread.textContent.includes('BLUE-1234') ||
        document.querySelector('[data-n2sf-composer-notice]'))) {
      throw new Error('masked message retained original or redundant popup');
    }
  }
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
  step = 'attachment';
  const attachment = document.createElement('span');
  attachment.setAttribute('data-testid', 'attachment-chip');
  sendButton.insertAdjacentElement('beforebegin', attachment);
  await draft(approved);
  await gesture(20, 'click');
  assertNotice('첨부');
  if (requests.length || contents(editor) !== approved) throw new Error('attachment went through');
  attachment.remove();
  await checkServer();
  if (location.hostname === 'chatgpt.com') {
    // Exercise both today's rich composer and the earlier textarea/button variant in this browser run.
    const form = editor.closest('form');
    form.removeAttribute('data-chatgpt-composer');
    form.innerHTML = '<textarea id="prompt-textarea"></textarea>' +
      '<button type="submit" data-testid="send-button">Send</button>';
    editor = form.querySelector('textarea');
    sendButton = form.querySelector('button');
    commit('');
  }
  step = 'untrusted';
  await attempt(raw, 'click', false);
  const modes = ['normal', 'delayed', 'disabled-raw', 'disabled-approved'];
  if (main.querySelector('form')) modes.push('unrelated');
  modes.push('ignore-all', 'ignore-mask', 'cancel', 'rerender', 'blur');
  for (const [index, mode] of modes.entries()) {
    step = mode;
    await trustedAttempt(mode, index);
  }
  step = 'change-chat';
  if (!blockCards().length) throw new Error('no block card in the conversation');
  // Reuse the very same composer DOM during a provider-side conversation switch.
  history.pushState({}, '', '/fixture/another-chat');
  const until = Date.now() + 1800;
  while (blockCards().length && Date.now() < until) await pause(25);
  if (blockCards().length) throw new Error('previous block card leaked into another conversation');
  history.replaceState({}, '', '/fixture');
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
