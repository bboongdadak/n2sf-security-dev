import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { DEMO_URL, makePac, PROVIDERS, proxyController, routingState } from "../src/routing.mjs";

const PAC = makePac();

function preferences(initial) {
  const data = { selectedProviders: initial };
  return {
    data,
    async get(key) {
      return { [key]: structuredClone(data[key]) };
    },
    async set(values) {
      Object.assign(data, structuredClone(values));
    },
  };
}

// An actual 0.1 PAC string, independent of the migration code.
const oldPac = `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, "");
  if (host === "chatgpt.com" || host === "claude.ai" || host === "n2sf-demo.test") {
    return "PROXY 127.0.0.1:18080";
  }
  return "DIRECT";
}`;

const ours = "controlled_by_this_extension";
const available = "controllable_by_this_extension";
function chromeSetting(initial, level = available) {
  const layer = { value: initial, levelOfControl: level };
  const changes = [];
  return {
    layer, changes,
    async get(opts) {
      assert.deepEqual(opts, { incognito: false });
      return structuredClone(layer);
    },
    async set({ scope, value }) {
      assert.equal(scope, "regular_only");
      changes.push("set");
      Object.assign(layer, { value, levelOfControl: ours });
    },
    async clear({ scope }) {
      assert.equal(scope, "regular_only");
      changes.push("clear");
      Object.assign(layer, { value: initial, levelOfControl: level });
    },
  };
}

test("only the local demo uses the proxy; navigating every provider uses a direct connection", () => {
  const route = runInNewContext(PAC + "\nFindProxyForURL");
  const proxied = "PROXY 127.0.0.1:18080";
  const fixture = new URL(DEMO_URL);
  assert.equal(route(fixture.href, fixture.hostname), proxied);
  for (const host of PROVIDERS) {
    assert.equal(route("https://" + host + "/", host), "DIRECT");
    assert.equal(route("https://" + host.toUpperCase() + "./", host.toUpperCase() + "."), "DIRECT");
    assert.equal(route("https://" + host + ".example.test/", host + ".example.test"), "DIRECT");
  }
  for (const host of ["localhost", "127.0.0.1", "example.com", "google.com"]) {
    assert.equal(route("https://" + host, host), "DIRECT");
  }
});

test("system mode requires explicit confirmation; conflicting settings and policies remain untouched", async () => {
  const system = chromeSetting({ mode: "system" });
  const control = proxyController(system, preferences());
  assert.deepEqual(await control.dispatch({type: "enable"}), {kind: "system"});
  assert.equal(system.changes.length, 0);
  assert.deepEqual(await control.dispatch({type: "enable", systemDirectConfirmed: true}), {kind: "active", selected: []});
  assert.equal(system.layer.value.pacScript.mandatory, true);
  assert.deepEqual(await control.dispatch({type: "disable"}), {kind: "system"});
  assert.deepEqual(system.changes, ["set", "clear"]);
  for (const [level, mode] of [
    [available, "fixed_servers"], [available, "pac_script"], [available, "auto_detect"],
    ["not_controllable", "direct"], ["controlled_by_other_extensions", "direct"],
  ]) {
    const existing = chromeSetting({mode}, level);
    const controller = proxyController(existing, preferences());
    await controller.dispatch({type: "enable", systemDirectConfirmed: true});
    await controller.dispatch({type: "disable"});
    assert.equal(existing.changes.length, 0);
  }
});

test("overlapping enable/disable from two popups finish off and never snapshot other proxy settings", async () => {
  const settings = chromeSetting({mode: "direct"});
  const stored = preferences();
  const { dispatch } = proxyController(settings, stored);
  await Promise.all([dispatch({type: "enable"}), dispatch({type: "enable"}), dispatch({type: "disable"})]);
  assert.deepEqual(settings.changes, ["set", "clear"]);
  assert.deepEqual(await dispatch({type: "status"}), {kind: "direct"});
  assert.deepEqual(stored.data.selectedProviders, []);
});

test("reports conflicts and failed writes without using a stored enabled flag", async () => {
  const settings = chromeSetting({mode: "direct"});
  const stored = preferences(["claude.ai"]);
  const controller = proxyController(settings, stored);
  settings.set = async () => { throw new Error("controlled"); };
  await assert.rejects(controller.dispatch({type: "enable"}));
  assert.deepEqual(stored.data.selectedProviders, []);
  assert.deepEqual(await controller.dispatch({type: "status"}), {kind: "direct"});
  assert.deepEqual(routingState({ levelOfControl: ours, value: {
    mode: "pac_script", pacScript: {data: PAC, mandatory: false},
  }}), {kind: "changed"});
  settings.layer.levelOfControl = "controlled_by_other_extensions";
  assert.deepEqual(await controller.dispatch({type: "disable"}), {kind: "other"});
  assert.equal(settings.changes.length, 0);
});

test("page access stays within the demo and the three exact HTTPS service hosts", async () => {
  const manifest = JSON.parse(await readFile(new URL("../manifest.json", import.meta.url)));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ["proxy", "webRequest", "storage", "alarms"]);
  const sites = PROVIDERS.map(host => "https://" + host + "/*");
  const patterns = ["http://n2sf-demo.test/*", "http://127.0.0.1/*", ...sites];
  assert.deepEqual(manifest.content_scripts.find(script => script.js.includes("src/dashboard-link.js")).include_globs,
    ["http://127.0.0.1:8765/"]);
  assert.ok(manifest.host_permissions.every(match => patterns.includes(match)));
  assert.deepEqual([...new Set(manifest.content_scripts.flatMap(script => script.matches))].sort(),
    patterns.sort());
  assert.equal(manifest.incognito, "not_allowed");
});

test("service selection persists across worker restart without rerouting the live sites", async () => {
  const settings = chromeSetting({mode: "direct"});
  const stored = preferences();
  await proxyController(settings, stored).dispatch({type: "enable"});
  const reopened = proxyController(settings, stored);
  await reopened.dispatch({type: "select", selected: ["claude.ai"]});
  assert.deepEqual(await reopened.read(), {kind: "active", selected: ["claude.ai"]});
  const selected = runInNewContext(settings.layer.value.pacScript.data + "\nFindProxyForURL");
  assert.equal(selected("https://chatgpt.com/", "chatgpt.com"), "DIRECT");
  assert.equal(selected("https://claude.ai/", "claude.ai"), "DIRECT");
  assert.deepEqual(settings.changes, ["set"]);
  await assert.rejects(reopened.dispatch({type: "select", selected: ["example.test"]}));
  await reopened.dispatch({type: "select", selected: []});
  const demoOnly = runInNewContext(settings.layer.value.pacScript.data + "\nFindProxyForURL");
  assert.equal(demoOnly(DEMO_URL, new URL(DEMO_URL).hostname), "PROXY 127.0.0.1:18080");
  assert.equal(demoOnly("https://claude.ai/", "claude.ai"), "DIRECT");
});

test("an existing active 0.1 installation migrates once and retains its opted-in providers", async () => {
  const settings = chromeSetting({mode: "system"});
  const stored = preferences();
  Object.assign(settings.layer, {
    levelOfControl: ours, value: {mode: "pac_script", pacScript: {mandatory: true, data: oldPac}},
  });
  const controller = proxyController(settings, stored);
  const migrated = {kind: "active", selected: ["chatgpt.com", "claude.ai"]};
  assert.deepEqual(await controller.read(), migrated);
  assert.deepEqual(stored.data.selectedProviders, migrated.selected);
  assert.equal(settings.layer.value.pacScript.data, PAC);
  assert.deepEqual(await proxyController(settings, stored).read(), migrated);
  assert.deepEqual(settings.changes, ["set"]);
  await controller.dispatch({type: "disable"});
  assert.deepEqual(stored.data.selectedProviders, []);
  assert.deepEqual(await controller.read(), {kind: "system"});
});

test("ownership changes deactivate composer checks and never migrate another extension's PAC", async () => {
  const settings = chromeSetting({mode: "direct"});
  const stored = preferences();
  const controller = proxyController(settings, stored);
  await controller.dispatch({type: "enable", selected: PROVIDERS});
  Object.assign(settings.layer, {
    levelOfControl: "controlled_by_other_extensions",
    value: {mode: "pac_script", pacScript: {mandatory: true, data: oldPac}},
  });
  assert.deepEqual(await controller.read(), {kind: "other"});
  assert.deepEqual(stored.data.selectedProviders, []);
  assert.deepEqual(settings.changes, ["set"]);
});

test("a migration write failure releases the known old site-wide block and deactivates checks", async () => {
  const settings = chromeSetting({mode: "direct"});
  Object.assign(settings.layer, {
    levelOfControl: ours, value: {mode: "pac_script", pacScript: {mandatory: true, data: oldPac}},
  });
  settings.set = async () => { throw new Error("PAC write failed"); };
  const stored = preferences();
  const controller = proxyController(settings, stored);
  await assert.rejects(controller.read(), /PAC write failed/);
  assert.deepEqual(settings.changes, ["clear"]);
  assert.deepEqual(stored.data.selectedProviders, []);
  assert.deepEqual(await controller.read(), {kind: "direct"});
});
