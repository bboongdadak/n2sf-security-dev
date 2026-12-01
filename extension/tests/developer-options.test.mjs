import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {test} from "node:test";

test("only the development install's top-level options page can change the shared decision port", async t => {
  const manifest = JSON.parse(await readFile(new URL("../manifest.json", import.meta.url), "utf8"));
  const listeners = [];
  const ignoredEvent = {addListener() {}};
  const extensionId = "a".repeat(32);
  const getURL = path => "chrome-extension://" + extensionId + "/" + path;
  const settings = {};
  const previousChrome = globalThis.chrome;
  let installType = "development";
  globalThis.chrome = {
    runtime: {
      id:extensionId, getURL, onMessage:{addListener:fn => listeners.push(fn)},
      onStartup:ignoredEvent, onInstalled:ignoredEvent,
    },
    management: {
      async getSelf() {
        if (installType === null) throw new Error("installation info unavailable");
        return {installType};
      },
    },
    storage: {local:{
      get:async key => ({[key]:settings[key]}),
      set:async values => Object.assign(settings, values),
    }},
    proxy: {settings:{onChange:ignoredEvent}},
    webRequest: {onCompleted:ignoredEvent},
    alarms: {onAlarm:ignoredEvent},
  };
  t.after(() => {
    if (previousChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = previousChrome;
  });
  await import("../src/worker.js");

  const options = {id:extensionId, frameId:0, tab:{id:3}, url:getURL(manifest.options_ui.page)};
  function send(message, sender = options) {
    return new Promise(resolve => {
      const responses = listeners.map(listener => listener(message, sender, resolve));
      if (!responses.includes(true)) resolve(undefined);
    });
  }
  const read = {type:"get-gemini-server"};
  const change = {type:"set-gemini-server", port:21001};
  for (const sender of [
    {...options, url:getURL(manifest.action.default_popup)}, {...options, url:"https://gemini.google.com/"},
    {...options, id:"b".repeat(32)}, {...options, frameId:1},
  ]) {
    assert.notEqual((await send(change, sender))?.ok, true);
  }
  for (const type of ["normal", "admin", "sideload", null]) {
    installType = type;
    assert.notEqual((await send(read))?.development, true);
    assert.notEqual((await send(change))?.ok, true);
  }
  assert.deepEqual(settings, {});

  installType = "development";
  const initial = await send(read);
  assert.equal(initial.development, true);
  assert.equal(initial.port, 18001);
  assert.equal((await send(change)).ok, true);
  assert.equal((await send(read)).port, change.port);
  assert.equal((await send({...change, port:18001})).ok, true);
  assert.equal((await send(read)).port, 18001);
});
