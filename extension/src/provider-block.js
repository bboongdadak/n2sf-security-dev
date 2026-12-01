// A local security notice is a sibling of conversation turns, never a provider message.
globalThis.createN2sfBlockNotices = function (layout) {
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
    if (route !== location.href) clear();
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

  function add(area, reason) {
    checkRoute();
    const place = locationFor(area);
    const card = document.createElement('section');
    card.setAttribute('data-n2sf-block-notice', '');
    card.setAttribute('role', 'alert');
    card.setAttribute('aria-label', 'N2SF 차단 사유');
    const title = document.createElement('strong');
    title.textContent = 'N2SF 차단 사유';
    const detail = document.createElement('p');
    detail.textContent = '전송을 차단했습니다. ' + reason;
    card.append(title, detail);
    const entry = {card, area, root: place.root, turn: place.turns.at(-1), slot: place.turns.length};
    entries.push(entry);
    mount(entry, entries.length - 1, place);
    if (card.isConnected) card.scrollIntoView({block: 'nearest', inline: 'nearest'});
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
