// A local security notice is a sibling of conversation turns, never a provider message.
globalThis.createN2sfChatResults = function (layout) {
  const hosts = {
    'chatgpt.com': {
      turn: '[data-testid^="conversation-turn-"], article[data-turn]',
      thread: '[data-testid="conversation-turns"], [role="log"]',
    },
    'claude.ai': {
      turn: '[data-testid="user-message"], [data-is-streaming]',
      wrapper: '[data-test-render-count]',
      thread: '[data-testid="conversation"], [data-testid="chat-messages"]',
    },
    'gemini.google.com': {
      turn: '.conversation-container',
      thread: 'infinite-scroller.chat-history, infinite-scroller, .chat-history',
      outerComposer: 'input-container',
    },
  };
  const host = hosts[location.hostname];
  const entries = [];
  let route = location.href;

  function clear() {
    for (const entry of entries) entry.card.remove();
    entries.length = 0;
    route = location.href;
  }

  function checkRoute() {
    if (route === location.href) return;
    const latest = entries.at(-1);
    if (latest?.followUntil > Date.now() && startsConversation(route)) {
      for (const old of entries.splice(0, entries.length - 1)) old.card.remove();
      latest.followUntil = 0;
      route = location.href;
    } else clear();
  }
  function startsConversation(from) {
    const previous = new URL(from);
    const current = new URL(location.href);
    if (previous.origin !== current.origin) return false;
    const paths = {
      'chatgpt.com': [/^\/$/, /^\/c\/[\w-]+\/?$/],
      'claude.ai': [/^\/(?:new)?\/?$/, /^\/chat\/[\w-]+\/?$/],
      'gemini.google.com': [/^\/(?:app)?\/?$/, /^\/app\/[\w-]+\/?$/],
    }[current.hostname];
    return paths?.[0].test(previous.pathname) && paths[1].test(current.pathname);
  }
  window.addEventListener('pagehide', clear);
  window.addEventListener('popstate', checkRoute);
  window.addEventListener('hashchange', checkRoute);
  window.navigation?.addEventListener('currententrychange', checkRoute);

  function locationFor(area) {
    const shell = host.outerComposer && area.closest(host.outerComposer);
    const composer = shell || area.closest('form') || area.closest(layout.area) || area;
    const root = composer.closest('main, [role="main"], chat-window');
    const safe = node => !node.contains(composer) && !composer.contains(node) &&
      !node.closest('form, [contenteditable="true"], [hidden], [inert], [aria-hidden="true"], dialog, [role="dialog"], nav, aside');
    const turns = new Set();
    if (root) {
      let previous;
      for (const element of root.querySelectorAll(host.turn)) {
        const turn = (host.wrapper && element.closest(host.wrapper)) || element;
        if (safe(turn) && !previous?.contains(turn)) {
          turns.add(turn);
          previous = turn;
        }
      }
    }
    // On a new conversation an identified, empty timeline may already be mounted.
    // A generic live region or scroller needs a chat turn to identify it as the timeline.
    const threads = root ? [...root.querySelectorAll(host.thread)].filter(node =>
      safe(node) && (!node.matches('[role="log"], infinite-scroller:not(.chat-history)') ||
        [...turns].some(turn => node.contains(turn)))) : [];
    return {composer, root, turns: [...turns], thread: threads.length === 1 ? threads[0] : null};
  }

  function mount(entry, index, place) {
    const {composer, turns, thread} = place;
    // A provider may replace the timeline or prepend older messages. Prefer the
    // original turn while it still exists. The saved slot is for same-route redraws.
    const anchor = entry.turn && turns.includes(entry.turn) ? entry.turn : turns[entry.slot - 1];
    const previous = entries[index - 1];
    entry.atComposer = false;
    if (previous?.card.isConnected && previous.area === entry.area &&
        previous.slot === entry.slot && previous.turn === entry.turn) {
      previous.card.after(entry.card);
      entry.atComposer = previous.atComposer;
    } else if (anchor) {
      anchor.after(entry.card);
    } else if (turns.length && entry.slot === 0) {
      turns[0].before(entry.card);
    } else if (thread) {
      thread.append(entry.card);
    } else if (!composer.parentElement?.closest('form, [contenteditable="true"]')) {
      composer.before(entry.card);
      entry.atComposer = true;
    }
  }

  const actions = {ALLOW:'허용', MASK:'마스킹', BLOCK:'차단', HOLD:'보류'};
  const outcomes = {
    proxy_allow:'프록시가 원문을 전달하고 상대 서버의 HTTP 응답을 받았습니다.',
    proxy_mask:'프록시가 마스킹 문장을 전달하고 상대 서버의 HTTP 응답을 받았습니다.',
    proxy_block:'프록시가 원문 전송을 차단했습니다.',
    proxy_hold:'프록시가 이번 전송을 보류했습니다.',
    proxy_stopped:'프록시가 판정을 집행하는 과정에서 전송을 중단했습니다.',
    server_allowed:'원문 전송을 요청했습니다.',
    server_masked:'승인된 마스킹 문장으로 전송을 요청했습니다.',
    server_blocked:'원문 전송을 차단했습니다.',
    server_held:'원문 전송을 보류했습니다.',
    server_unavailable:'판정을 확인할 수 없어 전송을 보류했습니다.',
    draft_changed:'검사 중 입력이 바뀌어 전송을 멈췄습니다.',
    mask_unconfirmed:'마스킹 결과를 입력창에서 확인할 수 없어 전송을 멈췄습니다.',
    unsupported_input:'일반 텍스트 입력을 확인할 수 없어 전송을 보류했습니다.',
    composer_interrupted:'작성창 상태가 바뀌어 전송을 멈췄습니다.',
  };
  function add(area, verdict, outcome, from = location.href) {
    const sent = ['server_allowed', 'server_masked', 'proxy_allow', 'proxy_mask'].includes(outcome);
    if (from !== location.href && !(sent && startsConversation(from))) return;
    if (area.closest('nav, aside, dialog, [role="dialog"], [inert]')) return;
    checkRoute();
    const place = locationFor(area);
    const card = document.createElement('section');
    const action = verdict?.localFailure || !verdict?.reasonCode ? null : verdict.action;
    const title = document.createElement('strong');
    const detail = document.createElement('p');
    const grade = document.createElement('small');
    card.setAttribute('data-n2sf-result', sent ? 'sent' : ['server_blocked','proxy_block'].includes(outcome) ? 'blocked' : 'held');
    card.setAttribute('role', sent ? 'status' : 'alert');
    card.setAttribute('aria-label', 'N2SF 전송 결과');
    title.textContent = 'N2SF · ' + (outcomes[outcome] ?? '전송을 보류했습니다.');
    detail.textContent = verdict?.explanation ?? '';
    const fields = [];
    const gradeNames = {C:'기밀', S:'민감', O:'공개'};
    for (const [key, label] of [['original','원문'], ['effective','결합 후'], ['replacement','마스킹 후']]) {
      const value = verdict?.grades?.[key];
      if (action && Object.hasOwn(gradeNames, value)) fields.push(label + ' ' + value + ' (' + gradeNames[value] + ')');
    }
    grade.textContent = '서버 판정 ' + (actions[action] ?? '미수신') +
      (outcome.startsWith('proxy_') ? '' : ' · ' + (fields.join(' · ') || '보안등급 미확인'));
    card.append(title);
    if (detail.textContent) card.append(detail);
    card.append(grade);
    if (entries.length >= 30) entries.shift().card.remove();
    const entry = {card, area, root: place.root, turn: place.turns.at(-1), slot: place.turns.length,
      followUntil:sent ? Date.now() + 5000 : 0};
    entries.push(entry);
    mount(entry, entries.length - 1, place);
    if (!sent && card.isConnected) card.scrollIntoView({block: 'nearest', inline: 'nearest'});
  }

  function restore() {
    checkRoute();
    for (const [index, entry] of entries.entries()) {
      if (entry.card.isConnected && !entry.atComposer) continue;
      if (!entry.area.isConnected) {
        // If the entire pane was replaced, rebind only with one unambiguous editor
        // on the original route. Never restore into another dialog or sidebar.
        const scope = entry.root?.isConnected ? entry.root : document;
        const editors = [...scope.querySelectorAll(layout.editor)].filter(editor =>
          !editor.closest('[role="dialog"], nav, aside, [hidden], [inert], [aria-hidden="true"]'));
        if (editors.length !== 1) continue;
        const area = editors[0].closest('form') || editors[0].closest(layout.area);
        if (!area) continue;
        entry.area = area;
      }
      const place = locationFor(entry.area);
      if (entry.card.isConnected && !place.thread && !place.turns.length) continue;
      entry.root = place.root;
      mount(entry, index, place);
    }
  }
  return {add, restore, clear};
};
