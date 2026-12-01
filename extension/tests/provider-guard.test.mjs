import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import vm from "node:vm";

const guardSource = await readFile(new URL("../src/provider-guard.js", import.meta.url), "utf8");
const blockSource = await readFile(new URL("../src/provider-block.js", import.meta.url), "utf8");
const maskSource = await readFile(new URL("../src/provider-mask.js", import.meta.url), "utf8");
const providerHosts = ["chatgpt.com", "claude.ai", "gemini.google.com"];

function testEachProvider(description, exercise) {
  for (const host of providerHosts) test(host + " " + description, () => exercise(host));
}

function guardContext(url, topFrame = true, loadHosts) {
  const events = [];
  const handlers = new Map();
  const notices = [];
  const monitor = { observing: false };
  // Only the browser APIs used during start and settings changes. DOM event and layout
  // behavior is exercised in the disposable Chromium integration test.
  const window = {
    addEventListener(type, fn) { events.push(type); handlers.set(type, fn); },
    removeEventListener(type, fn) { if (handlers.get(type) === fn) handlers.delete(type); },
  };
  window.top = topFrame ? window : {};
  let finishRead;
  let change;
  const initial = new Promise(resolve => { finishRead = resolve; });
  const context = vm.createContext({
    location: new URL(url), window, HTMLFormElement: class {}, HTMLTextAreaElement: class {},
    Element: class {}, setTimeout, clearTimeout, AbortController, crypto:{randomUUID},
    getComputedStyle: () => ({visibility: "visible", opacity: "1"}),
    document: {
      documentElement: null,
      createElement() { return {style: {}, setAttribute() {}, append() {}, remove() {}}; },
      body: { append(element) { notices.push(element.textContent); } },
      addEventListener(type, fn) { if (type === "DOMContentLoaded") fn(); },
    },
    MutationObserver: class {
      observe() { monitor.observing = true; }
      disconnect() { monitor.observing = false; }
    },
    chrome: { storage: {
      onChanged: { addListener(fn) { change = fn; } },
      local: { get: loadHosts || (() => initial) },
    } },
  });
  vm.runInContext(maskSource, context);
  vm.runInContext(blockSource, context);
  vm.runInContext(guardSource, context);
  return {events, handlers, notices, monitor, finishRead, context, settingsChanged: changes => change(changes, "local"), change: hosts =>
    change({selectedProviders: {newValue: hosts}}, "local")};
}

test("unrelated origins, HTTP, nondefault ports and subframes install no listeners", () => {
  for (const origin of ["http://chatgpt.com", "https://chatgpt.com:8443",
    "https://sub.claude.ai", "https://gemini.google.com.example"]) {
    assert.deepEqual(guardContext(origin).events, []);
  }
  assert.deepEqual(guardContext("https://chatgpt.com", false).events, []);
});

test("turning protection off wins over an older in-flight storage read", async () => {
  const guard = guardContext("https://chatgpt.com");
  guard.change([]);
  guard.finishRead({selectedProviders: ["chatgpt.com"]});
  await Promise.resolve();
  assert.equal(guard.monitor.observing, false);
  guard.change(["chatgpt.com"]);
  assert.equal(guard.monitor.observing, true);
  guard.change(["claude.ai"]);
  assert.equal(guard.monitor.observing, false);
  const login = new guard.context.Element();
  login.closest = () => null;
  for (const type of ["keydown", "keypress", "keyup"]) {
    guard.handlers.get(type)({target: login, get key() { assert.fail("Unrelated key inspected"); }});
  }
  const registered = guard.events.length;
  vm.runInContext(guardSource, guard.context);
  assert.equal(guard.events.length, registered);
});

test("an enabled guard filters unrelated input targets before reading any key", () => {
  const guard = guardContext("https://chatgpt.com");
  guard.change(["chatgpt.com"]);
  const search = new guard.context.Element();
  search.closest = () => null;
  guard.handlers.get("keydown")({target: search, get key() { assert.fail("Unrelated key inspected"); }});
});

test("a second editor in the chat form, even hidden, holds without reading any text", () => {
  const guard = guardContext("https://chatgpt.com");
  guard.change(["chatgpt.com"]);
  const form = new guard.context.HTMLFormElement();
  form.closest = () => null;
  form.querySelector = selector => selector.includes("send-button") ? {} : null;
  const unreadable = { get value() { throw new Error("Ambiguous editor must not be read"); } };
  form.querySelectorAll = () => [unreadable, {hidden: true}];
  let stopped = false;
  guard.handlers.get("submit")({target: form, preventDefault() {}, stopImmediatePropagation() {stopped = true;}});
  assert.equal(stopped, true);
  assert.match(guard.notices[0], /보류/);
});

test("a generic Claude document editor outside chat remains editable on form submission", () => {
  const guard = guardContext("https://claude.ai");
  guard.change(["claude.ai"]);
  const form = new guard.context.HTMLFormElement();
  form.closest = () => null;
  form.querySelector = () => null;
  form.querySelectorAll = () => [{ matches: () => false }];
  guard.handlers.get("submit")({target: form, preventDefault() { assert.fail("Unrelated form"); }});
  assert.equal(guard.notices.length, 0);
});

test("a standalone submit cannot authorize masking even with a trusted event and user activation", () => {
  const guard = guardContext("https://chatgpt.com");
  guard.change(["chatgpt.com"]);
  const form = new guard.context.HTMLFormElement();
  const editor = new guard.context.HTMLTextAreaElement();
  editor.value = "공유 코드 DEMO-1234";
  editor.closest = () => null;
  editor.getBoundingClientRect = () => ({width: 300, height: 40});
  editor.focus = () => assert.fail("An untrusted submit must not start editing");
  form.closest = () => null;
  const button = {click() { assert.fail("A user gesture is required"); }};
  form.querySelector = selector => selector.includes("send-button") ? button : null;
  form.querySelectorAll = selector => selector.includes("prompt-textarea") ? [editor] : [];
  guard.context.navigator = {userActivation: {isActive: true}};
  for (const isTrusted of [false, true]) {
    let stopped = false;
    guard.handlers.get("submit")({type: "submit", target: form, isTrusted,
      preventDefault() {}, stopImmediatePropagation() {stopped = true;}});
    assert.ok(stopped);
    assert.equal(editor.value, "공유 코드 DEMO-1234");
    assert.match(guard.notices.at(-1), /직접 보내기/);
  }
});

test("a recognized aria-disabled chat button cannot dispatch a draft", () => {
  const guard = guardContext("https://chatgpt.com");
  guard.change(["chatgpt.com"]);
  const form = new guard.context.HTMLFormElement();
  const button = new guard.context.Element();
  button.form = form;
  button.closest = () => button;
  button.getAttribute = () => "true";
  form.closest = () => null;
  form.querySelector = selector => selector.includes("send-button") ? button : null;
  form.querySelectorAll = () => [{get value() {assert.fail("Disabled composer was read");}}];
  let stopped = false;
  guard.handlers.get("click")({type: "click", target: button, isTrusted: true,
    preventDefault() {}, stopImmediatePropagation() {stopped = true;}});
  assert.ok(stopped);
});

test("storage failure retries, then holds until settings recover", async () => {
  let reads = 0;
  const guard = guardContext("https://claude.ai", true, async () => {
    reads++;
    throw new Error("unavailable");
  });
  await new Promise(resolve => setTimeout(resolve, 380));
  assert.equal(reads, 2);
  assert.equal(guard.monitor.observing, true);
  assert.match(guard.notices.at(-1), /전송을 보류/);
  guard.change(["claude.ai"]);
  assert.equal(guard.monitor.observing, true);
});

function serverComposer({readSettings = false, host = "chatgpt.com"} = {}) {
  const guard = guardContext("https://" + host);
  const { context, handlers } = guard;
  if (!readSettings) guard.change([host]);
  const form = new context.HTMLFormElement();
  const editor = new context.HTMLTextAreaElement();
  const button = new context.Element();
  editor.value = "팀 서버에서 검사할 일반 문장";
  context.navigator = {userActivation:{isActive:true}};
  context.document.visibilityState = "visible";
  context.document.hasFocus = () => true;
  const documentEvents = new Map();
  context.document.addEventListener = (type, fn) => documentEvents.set(type, fn);
  context.document.removeEventListener = (type, fn) => {
    if (documentEvents.get(type) === fn) documentEvents.delete(type);
  };
  editor.isConnected = form.isConnected = true;
  button.form = form;
  editor.closest = form.closest = () => null;
  button.closest = selector => selector.includes("send-button") ? button : null;
  editor.getBoundingClientRect = button.getBoundingClientRect = () => ({width:30, height:30});
  button.getAttribute = () => null;
  form.querySelector = selector => selector.includes("send-button") ? button : null;
  form.querySelectorAll = selector => {
    if (selector.includes("send-button")) return [button];
    if (["prompt-textarea", "rich-textarea", "chat-input"].some(part => selector.includes(part))) return [editor];
    return [];
  };
  editor.focus = () => { context.document.activeElement = editor; };
  const editorEvents = new Map();
  editor.addEventListener = (key, fn, options) => {
    editorEvents.set(key, {fn, signal:options?.signal});
  };
  editor.removeEventListener = (key, fn) => {
    if (editorEvents.get(key)?.fn === fn) editorEvents.delete(key);
  };
  const dispatchEditor = (type, event) => {
    const listener = editorEvents.get(type);
    if (listener && !listener.signal?.aborted) listener.fn(event);
  };
  const insertedPanels = [];
  form.before = panel => insertedPanels.push(panel);
  const delivered = [];
  function click(isTrusted) {
    let stopped = false;
    handlers.get("click")({type:"click", target:button, isTrusted,
      preventDefault() {}, stopImmediatePropagation() { stopped = true; }});
    if (!stopped) delivered.push(editor.value);
    return stopped;
  }
  button.click = () => click(false);
  function submit(submitter) {
    let stopped = false;
    handlers.get("submit")({type:"submit",target:form,submitter,isTrusted:true,
      preventDefault() {},stopImmediatePropagation() { stopped = true; }});
    return stopped;
  }
  const requests = [];
  const audits = [];
  const auditMessages = [];
  context.chrome.runtime = {sendMessage(message) {
    if (message.type === "browser-decision") {
      audits.push(message.reason);
      auditMessages.push({...message});
      return Promise.resolve({ok:true});
    }
    return new Promise(resolve => requests.push({message, resolve}));
  }};
  return {guard, editor, button, requests, audits, auditMessages, delivered, click, submit, insertedPanels,
    focusOn(target) {
      const previous = context.document.activeElement;
      context.document.activeElement = target || context.document.body;
      const out = {target:previous, relatedTarget:target};
      if (previous === editor) {
        dispatchEditor("focusout", out);
      }
      documentEvents.get("focusout")?.(out);
      const event = {target:context.document.activeElement, relatedTarget:previous};
      if (target === editor) dispatchEditor("focus", event);
      documentEvents.get("focusin")?.(event);
      handlers.get("focusin")?.(event);
    },
    setVisibility(value) {
      context.document.visibilityState = value;
      documentEvents.get("visibilitychange")?.();
    },
    setWindowFocus(focused) {
      context.document.hasFocus = () => focused;
      handlers.get(focused ? "focus" : "blur")?.({target:context.window});
    },
    keydown(event) { dispatchEditor("keydown", event); },
    edit(value) {editor.value = value; dispatchEditor("input");},
    reply(result) {
      const request = requests.at(-1);
      request.resolve({requestId:request.message.requestId, ...result});
      return new Promise(resolve => setImmediate(resolve));
    }};
}

testEachProvider("holds a late approval even when the page timer has not run yet", async host => {
  for (const action of ["ALLOW", "MASK"]) {
    const composer = serverComposer({host});
    let now = 1000;
    composer.guard.context.Date = {now:() => now};
    composer.click(true);
    const [request] = composer.requests;
    assert.equal(request.message.type, "inspect-prompt");
    assert.equal(request.message.expiresAt, now + 25_000);
    now = request.message.expiresAt;
    await composer.reply({action, reason_code:"approved", ...(action === "MASK" && {replacement:"[마스킹됨]"})});
    assert.equal(composer.delivered.length, 0);
    assert.deepEqual(composer.audits, ["server_unavailable"]);
    assert.match(composer.guard.notices.at(-1), /25초/);
  }
});

test("each provider waits silently and coalesces repeated send gestures", async () => {
  for (const host of providerHosts) {
    const composer = serverComposer({host});
    assert.ok(composer.click(true));
    assert.ok(composer.click(true));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(composer.requests.length, 1, host);
    assert.deepEqual(composer.delivered, [], host);
    assert.deepEqual(composer.insertedPanels, [], host);
    assert.deepEqual(composer.guard.notices, [], host);
    await composer.reply({action:"ALLOW", reason_code:"approved"});
    assert.deepEqual(composer.delivered, [composer.editor.value], host);
    assert.deepEqual(composer.audits, ["server_allowed"], host);
  }
});

testEachProvider("leaves Escape to the site while a verdict is pending", async host => {
  const composer = serverComposer({host});
  const original = composer.editor.value;
  composer.click(true);
  composer.keydown({key:"Escape", isTrusted:true,
    preventDefault() {assert.fail("Escape must remain available to the site");},
    stopImmediatePropagation() {assert.fail("Escape must propagate");}});
  assert.deepEqual(composer.auditMessages, []);
  await composer.reply({action:"ALLOW", reason_code:"approved"});
  assert.deepEqual(composer.delivered, [original]);
  assert.deepEqual(composer.audits, ["server_allowed"]);
});

test("a click on the Gemini transcript leaves the pending verdict in control of the original draft", async () => {
  for (const [action, reason] of [["ALLOW","server_allowed"], ["HOLD","server_held"], ["BLOCK","server_blocked"]]) {
    const composer = serverComposer({host:"gemini.google.com"});
    const original = composer.editor.value;
    composer.click(true);
    await new Promise(resolve => setImmediate(resolve));
    // Clicking non-focusable transcript text blurs the editor with a null relatedTarget.
    composer.focusOn(null);
    assert.deepEqual(composer.audits, []);
    assert.deepEqual(composer.guard.notices, []);
    assert.deepEqual(composer.delivered, []);
    await composer.reply({action, reason_code:"test_verdict"});
    assert.deepEqual(composer.audits, [reason]);
    assert.deepEqual(composer.delivered, action === "ALLOW" ? [original] : []);
    assert.equal(composer.editor.value, original);
    if (action === "HOLD") assert.match(composer.guard.notices.at(-1), /보류/);
    if (action === "BLOCK") assert.equal(composer.insertedPanels.length, 1);
  }
});

testEachProvider("applies the server verdict once while another input, tab or window is active", async host => {
  for (const leave of ["other input", "hidden tab", "unfocused window"]) {
    for (const [action, reason] of [["ALLOW","server_allowed"], ["HOLD","server_held"], ["BLOCK","server_blocked"]]) {
      const composer = serverComposer({host});
      const original = composer.editor.value;
      composer.click(true);
      if (leave === "other input") composer.focusOn(new composer.guard.context.HTMLTextAreaElement());
      if (leave === "hidden tab") composer.setVisibility("hidden");
      if (leave === "unfocused window") composer.setWindowFocus(false);
      const otherFocus = composer.guard.context.document.activeElement;
      assert.deepEqual(composer.audits, [], leave);
      await composer.reply({action, reason_code:"test_verdict"});
      assert.equal(composer.guard.context.document.activeElement, otherFocus, leave);
      assert.deepEqual(composer.delivered, action === "ALLOW" ? [original] : [], leave);
      assert.deepEqual(composer.audits, [reason], leave);
    }
  }
});

function installVerifiedMaskEditor(composer) {
  const {editor, button, guard} = composer;
  const ctx = guard.context;
  ctx.InputEvent = class {};
  ctx.window.getSelection = () => ({});
  editor.setSelectionRange = (start, end) => { editor.selectionStart = start; editor.selectionEnd = end; };
  editor.dispatchEvent = () => true;
  ctx.document.execCommand = (command, _ui, value) => {
    assert.equal(ctx.document.visibilityState, "visible");
    assert.equal(ctx.document.hasFocus(), true);
    assert.equal(ctx.document.activeElement, editor);
    editor.value = command === "delete" ? "" : value;
    button.disabled = editor.value === "";
    guard.handlers.get("input")({target:editor, isTrusted:true});
    return true;
  };
  ctx.requestAnimationFrame = callback => setImmediate(callback);
  ctx.cancelAnimationFrame = clearImmediate;
}

test("Gemini refocuses the verified draft for masking after a click on transcript text", async () => {
  const composer = serverComposer({host:"gemini.google.com"});
  installVerifiedMaskEditor(composer);
  composer.click(true);
  await new Promise(resolve => setImmediate(resolve));
  composer.focusOn(null);
  const replacement = "검토한 [마스킹됨] 문장";
  await composer.reply({action:"MASK", reason_code:"replacement_approved", replacement});
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(composer.delivered, [replacement]);
  assert.deepEqual(composer.audits, ["server_masked"]);
});

testEachProvider("keeps an approved mask pending and only edits the original composer when focus returns", async host => {
  for (const leave of ["other input", "hidden tab", "unfocused window"]) {
    const composer = serverComposer({host});
    const {editor, guard} = composer;
    const original = editor.value;
    const other = new guard.context.HTMLTextAreaElement();
    other.value = "다른 입력칸";
    installVerifiedMaskEditor(composer);
    composer.click(true);
    if (leave === "other input") composer.focusOn(other);
    if (leave === "hidden tab") composer.setVisibility("hidden");
    if (leave === "unfocused window") composer.setWindowFocus(false);
    const replacement = "검토한 [마스킹됨] 문장";
    await composer.reply({action:"MASK", reason_code:"replacement_approved", replacement});
    assert.deepEqual(composer.audits, [], leave);
    assert.deepEqual(composer.delivered, [], leave);
    assert.equal(editor.value, original, leave);
    assert.equal(other.value, "다른 입력칸", leave);
    if (leave === "other input") {
      assert.equal(guard.context.document.activeElement, other);
      composer.focusOn(editor);
    }
    if (leave === "hidden tab") composer.setVisibility("visible");
    if (leave === "unfocused window") composer.setWindowFocus(true);
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(composer.delivered, [replacement], leave);
    assert.deepEqual(composer.audits, ["server_masked"], leave);
    assert.equal(other.value, "다른 입력칸", leave);
  }
});

test("a draft edit invalidates an approved mask waiting on the original tab", async () => {
  const composer = serverComposer({host:"gemini.google.com"});
  installVerifiedMaskEditor(composer);
  composer.click(true);
  composer.setVisibility("hidden");
  await composer.reply({action:"MASK", reason_code:"replacement_approved", replacement:"[마스킹됨]"});
  composer.edit("수정된 입력");
  composer.setVisibility("visible");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(composer.editor.value, "수정된 입력");
  assert.deepEqual(composer.delivered, []);
  assert.deepEqual(composer.audits, ["draft_changed"]);
});

test("hiding the tab after the original is cleared pauses masking without sending a partial draft", async () => {
  const composer = serverComposer({host:"gemini.google.com"});
  const {editor, guard} = composer;
  installVerifiedMaskEditor(composer);
  const edit = guard.context.document.execCommand;
  guard.context.document.execCommand = (command, ...args) => {
    const result = edit(command, ...args);
    if (command === "delete") queueMicrotask(() => composer.setVisibility("hidden"));
    return result;
  };
  composer.click(true);
  const replacement = "검토한 [마스킹됨] 문장";
  await composer.reply({action:"MASK", reason_code:"replacement_approved", replacement});
  assert.equal(editor.value, "");
  // Background tabs can stay hidden longer than the active composer's 900ms readiness check.
  await new Promise(resolve => setTimeout(resolve, 1000));
  assert.deepEqual(composer.audits, []);
  assert.deepEqual(composer.delivered, []);
  composer.setVisibility("visible");
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(composer.audits, ["server_masked"]);
  assert.deepEqual(composer.delivered, [replacement]);
});

testEachProvider("holds on draft edit, route change, server setting change or timeout", async host => {
  for (const interruptedBy of ["edit","navigation","server setting","timeout"]) {
    const composer = serverComposer({host});
    if (interruptedBy === "timeout") composer.guard.context.setTimeout = fn => setTimeout(fn, 0);
    composer.click(true);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(composer.insertedPanels, []);
    if (interruptedBy === "edit") composer.edit("수정된 입력");
    else if (interruptedBy === "navigation") {
      composer.guard.context.location.pathname = "/app/second";
      composer.guard.handlers.get("popstate")();
    } else if (interruptedBy === "server setting") {
      composer.guard.settingsChanged({geminiDecisionServer:{newValue:{port:18234,revision:randomUUID()}}});
    } else {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    await composer.reply({action:"ALLOW",reason_code:"approved"});
    assert.deepEqual(composer.delivered, []);
    const reasons = {edit:"draft_changed", navigation:"composer_interrupted", "server setting":"composer_interrupted", timeout:"server_unavailable"};
    assert.deepEqual(composer.audits,[reasons[interruptedBy]]);
    assert.deepEqual(composer.insertedPanels, []);
  }
});

test("server allow sends the same draft once after one trusted gesture", async () => {
  const composer = serverComposer();
  assert.ok(composer.click(false));
  assert.equal(composer.requests.length, 0);
  assert.ok(composer.click(true));
  assert.ok(composer.click(true));
  assert.deepEqual(composer.delivered, []);
  assert.equal(composer.requests.length, 1);
  assert.equal(composer.requests[0].message.prompt, composer.editor.value);
  await composer.reply({action:"ALLOW",reason_code:"open_grade_allowed"});
  assert.deepEqual(composer.delivered,[composer.editor.value]);
  assert.deepEqual(composer.audits,["server_allowed"]);
  assert.deepEqual(composer.auditMessages,[{type:"browser-decision", reason:"server_allowed",
    decisionRequestId:composer.requests[0].message.requestId}]);
  assert.ok(composer.click(false));
  assert.equal(composer.delivered.length,1);
});

test("server holds, blocks and malformed or mismatched responses keep the original", async () => {
  for (const [result,reason] of [
    [{action:"HOLD",reason_code:"analysis_unavailable"},"server_held"],
    [{action:"BLOCK",reason_code:"permission_denied"},"server_blocked"],
    [{action:"BLOCK",reason_code:"DIFC.test-BLOCK"},"server_blocked"],
    [{action:"HOLD",reason_code:"decision_unavailable"},"server_unavailable"],
    [{requestId:randomUUID(),action:"ALLOW",reason_code:"open_grade_allowed"},"server_unavailable"],
    [{action:"MASK",reason_code:"replacement_approved",replacement:""},"server_unavailable"],
  ]) {
    const composer = serverComposer();
    const original = composer.editor.value;
    composer.click(true);
    await composer.reply(result);
    assert.equal(composer.editor.value,original);
    assert.deepEqual(composer.delivered,[]);
    assert.deepEqual(composer.audits,[reason]);
    assert.equal(composer.auditMessages[0].decisionRequestId, composer.requests[0].message.requestId);
  }
});

test("mask limit and store failures use distinct local HOLD notices and keep the draft", async () => {
  for (const [reasonCode, message] of [
    ["mask_attempt_limit_reached", "시도 한도에 도달했습니다"],
    ["mask_attempt_store_unavailable", "시도 횟수를 확인할 수 없습니다"],
    ["qwen_classification_unresolved", "전송 근거를 확인할 수 없습니다"],
    ["qwen_analysis_unavailable", "로컬 Qwen 분석을 완료할 수 없습니다"],
    ["qwen_analysis_timeout", "제한 시간 안에 분석을 마치지 못했습니다"],
    ["qwen_analysis_busy", "다른 요청을 검사하고 있습니다"],
    ["qwen_model_warming", "이 문장은 전송되지 않았습니다"],
    ["qwen_combination_unverified", "전송 권한과 결합 후 등급"],
  ]) {
    const composer = serverComposer();
    const draft = composer.editor.value;
    composer.click(true);
    await composer.reply({action: "HOLD", reason_code: reasonCode});
    assert.ok(composer.guard.notices.at(-1).includes(message));
    assert.deepEqual(composer.audits, ["server_held"]);
    assert.deepEqual(composer.delivered, []);
    assert.equal(composer.editor.value, draft);
  }
});

test("the approved synchronous button click admits only its own form submission", async () => {
  const composer = serverComposer();
  const click = composer.button.click;
  const stopped = [];
  composer.button.click = () => {
    click();
    stopped.push(composer.submit(null), composer.submit({}), composer.submit(composer.button),
      composer.submit(composer.button));
  };
  composer.click(true);
  await composer.reply({action:"ALLOW",reason_code:"DIFC.allow-grade.O"});
  assert.deepEqual(stopped,[true,true,false,true]);
  assert.ok(composer.submit(composer.button));
});

test("a provider moving focus inside a released click keeps its send observation", async () => {
  const composer = serverComposer();
  const click = composer.button.click;
  composer.button.click = () => {
    click();
    composer.setWindowFocus(false);
  };
  composer.click(true);
  await composer.reply({action:"ALLOW", reason_code:"open_grade_allowed"});
  assert.deepEqual(composer.delivered,[composer.editor.value]);
  assert.deepEqual(composer.auditMessages,[{type:"browser-decision", reason:"server_allowed",
    decisionRequestId:composer.requests[0].message.requestId}]);
});

test("editing a draft or disabling protection invalidates an in-flight approval", async () => {
  for (const [interrupt, reason] of [[c => c.edit("새 초안"), "draft_changed"],
    [c => c.guard.change([]), "composer_interrupted"]]) {
    const composer = serverComposer();
    composer.click(true);
    interrupt(composer);
    assert.deepEqual(composer.audits, [reason]);
    await composer.reply({action:"MASK",reason_code:"replacement_approved",replacement:"새로운 마스킹본"});
    assert.deepEqual(composer.delivered, []);
    assert.deepEqual(composer.auditMessages, [{type:"browser-decision", reason,
      decisionRequestId:composer.requests[0].message.requestId}]);
  }
});

test("a new gesture after editing uses its own ID even if the old approval arrives last", async () => {
  const composer = serverComposer();
  composer.click(true);
  const old = composer.requests[0];
  composer.edit("다른 초안");
  composer.click(true);
  const next = composer.requests[1];
  assert.notEqual(old.message.requestId, next.message.requestId);
  await composer.reply({action:"ALLOW",reason_code:"open_grade_allowed"});
  old.resolve({requestId:old.message.requestId,action:"ALLOW",reason_code:"open_grade_allowed"});
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(composer.delivered, ["다른 초안"]);
  assert.deepEqual(composer.auditMessages.map(m => [m.reason,m.decisionRequestId]), [
    ["draft_changed",old.message.requestId], ["server_allowed",next.message.requestId],
  ]);
});

test("an edit after a MASK response records the change while the approved replacement is being applied", async () => {
  const composer = serverComposer();
  const {editor, guard} = composer;
  const ctx = guard.context;
  ctx.InputEvent = class {};
  ctx.window.getSelection = () => ({});
  editor.setSelectionRange = (start,end) => {editor.selectionStart = start; editor.selectionEnd = end;};
  editor.dispatchEvent = () => true;
  ctx.document.execCommand = (command, _ui, value) => {
    editor.value = command === "delete" ? "" : value;
    guard.handlers.get("input")?.({target:editor,isTrusted:true});
  };
  // The provider has acknowledged the deletion; the mask sender is waiting for
  // the site's disabled Send state before inserting the replacement.
  ctx.requestAnimationFrame = () => 1;
  ctx.cancelAnimationFrame = () => {};
  composer.click(true);
  await composer.reply({action:"MASK", reason_code:"replacement_approved", replacement:"[마스킹됨]"});
  assert.equal(editor.value,"");
  assert.deepEqual(composer.audits,[]);
  composer.edit("이어서 쓴 새 초안");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(editor.value,"이어서 쓴 새 초안");
  assert.deepEqual(composer.delivered,[]);
  assert.deepEqual(composer.auditMessages, [{type:"browser-decision",reason:"draft_changed",
    decisionRequestId:composer.requests[0].message.requestId}]);
});

test("a non-text draft never goes to a decision server and records no correlation ID", () => {
  const composer = serverComposer();
  composer.editor.value = "";
  composer.click(true);
  assert.equal(composer.requests.length, 0);
  assert.deepEqual(composer.auditMessages,[{type:"browser-decision",reason:"unsupported_input"}]);
});

test("an old demo setting and its known public example still require a server decision", async () => {
  const composer = serverComposer({readSettings:true});
  composer.editor.value = "새빛 프로젝트의 공개 일정은 12월 20일입니다.";
  assert.ok(composer.click(true));
  assert.equal(composer.requests.length, 0);
  composer.guard.finishRead({selectedProviders:["chatgpt.com"], decisionMode:"demo"});
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(composer.click(true));
  assert.equal(composer.requests.length, 1);
  await composer.reply({action:"HOLD", reason_code:"decision_unavailable"});
  assert.deepEqual(composer.delivered, []);
  assert.deepEqual(composer.audits, ["server_unavailable"]);
});

test("protection off allows native delivery without a decision request", () => {
  const composer = serverComposer();
  composer.guard.change([]);
  assert.equal(composer.click(true), false);
  assert.deepEqual(composer.delivered, [composer.editor.value]);
  assert.deepEqual(composer.requests, []);
  assert.deepEqual(composer.audits, []);
});
