import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import vm from "node:vm";

const policySource = await readFile(new URL("../src/prompt-policy.js", import.meta.url), "utf8");
const guardSource = await readFile(new URL("../src/provider-guard.js", import.meta.url), "utf8");
const maskSource = await readFile(new URL("../src/provider-mask.js", import.meta.url), "utf8");
const { assess } = vm.runInNewContext(policySource);
const schedule = "새빛 프로젝트의 공개 일정은 12월 20일입니다.";
const masked = "공유 코드 [마스킹됨]";

test("only the exact approved text and reviewed replacement are allowed", () => {
  assert.equal(assess(schedule).action, "ALLOW");
  assert.equal(assess(masked).action, "ALLOW");
  for (const text of [undefined, null, "", "안녕하세요", schedule + " ", schedule + "\n",
    schedule + " 내부 메모", "공유 코드 DEMO-1234\n", "공유 코드 DEMO-１２３４"]) {
    assert.equal(assess(text).action, "HOLD");
  }
});

test("a mask produces only a separately approved replacement", () => {
  const original = "공유 코드 DEMO-9876";
  const result = assess(original);
  assert.equal(result.action, "MASK");
  assert.equal(result.replacement, masked);
  assert.ok(!JSON.stringify(result).includes("9876"));
  assert.equal(assess(result.replacement).action, "ALLOW");
  assert.equal(assess(result.replacement + " " + original).action, "HOLD");
});

test("a restricted header inside an otherwise allowed or maskable draft blocks it", () => {
  for (const type of ["", "RSA ", "EC ", "ENCRYPTED ", "DSA ", "OPENSSH "]) {
    const input = schedule + "\n-----BEGIN " + type + "PRIVATE KEY-----\n공유 코드 DEMO-1234";
    assert.equal(assess(input).action, "BLOCK");
  }
});

function guardContext(url, topFrame = true, loadHosts) {
  const events = [];
  const handlers = new Map();
  const notices = [];
  const monitor = { observing: false };
  // Only the browser APIs used during start and settings changes. DOM event and layout
  // behavior is exercised in the disposable Chromium integration test.
  const window = { addEventListener(type, fn) { events.push(type); handlers.set(type, fn); } };
  window.top = topFrame ? window : {};
  let finishRead;
  let change;
  const initial = new Promise(resolve => { finishRead = resolve; });
  const context = vm.createContext({
    location: new URL(url), window, HTMLFormElement: class {}, HTMLTextAreaElement: class {},
    Element: class {}, setTimeout, getComputedStyle: () => ({visibility: "visible", opacity: "1"}),
    document: {
      documentElement: null,
      createElement() { return {style: {}, setAttribute() {}, remove() {}}; },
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
  vm.runInContext(policySource, context);
  vm.runInContext(maskSource, context);
  vm.runInContext(guardSource, context);
  return {events, handlers, notices, monitor, finishRead, context, change: hosts =>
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

test("storage failure retries, then visibly releases the guard until settings recover", async () => {
  let reads = 0;
  const guard = guardContext("https://claude.ai", true, async () => {
    reads++;
    throw new Error("unavailable");
  });
  await new Promise(resolve => setTimeout(resolve, 380));
  assert.equal(reads, 2);
  assert.equal(guard.monitor.observing, false);
  assert.match(guard.notices.at(-1), /전송 검사가 꺼졌습니다/);
  guard.change(["claude.ai"]);
  assert.equal(guard.monitor.observing, true);
});
