import { proxyController, routingState } from "./routing.mjs";
import { createDecisionListener, providerOrigin } from "./decision-client.mjs";
import { readDecisionServer, saveDecisionPort } from "./gemini-server.mjs";
import "./notice-worker.js";
import "./browser-audit.js";

const controller = proxyController(chrome.proxy.settings, chrome.storage.local);
const popup = chrome.runtime.getURL("src/popup.html");
const developerOptions = chrome.runtime.getURL("src/developer-options.html");

async function isProtected(hostname) {
  const route = routingState(await chrome.proxy.settings.get({incognito: false}));
  if (route.kind !== "active") return false;
  const {selectedProviders} = await chrome.storage.local.get("selectedProviders");
  return Array.isArray(selectedProviders) && selectedProviders.includes(hostname);
}

// A tab loaded before the upgrade can still ask which inspection route to use.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.type === "prepare-gemini-inspection" &&
      providerOrigin(sender, chrome.runtime.id) === "https://gemini.google.com") reply({mode:"short"});
  return false;
});

chrome.runtime.onMessage.addListener(createDecisionListener({
  extensionId: chrome.runtime.id,
  getDecisionServer: () => readDecisionServer(chrome.storage.local),
  isProtected,
}));

async function refreshBadge() {
  try {
    const { kind } = await controller.read();
    const active = kind === "active";
    await chrome.action.setBadgeBackgroundColor({
      color: kind === "changed" ? "#58645e" : active ? "#167047" : "#ad3434",
    });
    await chrome.action.setBadgeText({ text: kind === "changed" ? "?" : active ? "ON" : "OFF" });
  } catch {
    await chrome.action.setBadgeBackgroundColor({ color: "#58645e" });
    await chrome.action.setBadgeText({ text: "?" });
  }
}

chrome.proxy.settings.onChange.addListener(refreshBadge);
chrome.runtime.onStartup.addListener(refreshBadge);
chrome.runtime.onInstalled.addListener(refreshBadge);

async function developerPortSettings(message) {
  const installation = await chrome.management.getSelf();
  if (installation.installType !== "development") return {ok:false, development:false};
  try {
    const setting = message.type === "get-gemini-server"
      ? await readDecisionServer(chrome.storage.local)
      : await saveDecisionPort(chrome.storage.local, message.port);
    return {ok:true, development:true, port:setting.port};
  } catch {
    // The developer can still restore the default when the stored value is invalid.
    return {ok:false, development:true};
  }
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  // Existing options pages use these message names for the shared loopback port.
  if (message?.type === "get-gemini-server" || message?.type === "set-gemini-server") {
    if (sender.url !== developerOptions || sender.frameId !== 0) return false;
    developerPortSettings(message).then(reply, () => reply({ok:false}));
    return true;
  }
  if (sender.url !== popup || !["status", "enable", "disable"].includes(message?.type)) return false;
  controller.dispatch(message).then(
    state => reply({ ok: true, state }),
    () => reply({ ok: false }),
  );
  return true;
});
