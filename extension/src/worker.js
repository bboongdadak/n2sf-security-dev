import { probeTeamProxy, proxyController } from "./routing.mjs";
import { listenForProxyResults } from "./proxy-result.mjs";
import { watchClientConnection } from "./client-heartbeat.mjs";
// Allow observations queued by the previous version to finish syncing.
import "./browser-audit.js";

const controller = proxyController(chrome.proxy.settings, chrome.storage.local);
const popup = chrome.runtime.getURL("src/popup.html");
watchClientConnection(chrome);
listenForProxyResults(chrome.webRequest, chrome.tabs, async () => (await controller.read()).kind === "active");

async function refreshBadge() {
  try {
    const { kind } = await controller.read();
    const active = kind === "active";
    const unknown = kind === "changed" || kind === "migration_failed";
    await chrome.action.setBadgeBackgroundColor({
      color: unknown ? "#58645e" : active ? "#167047" : "#ad3434",
    });
    await chrome.action.setBadgeText({ text: unknown ? "?" : active ? "ON" : "OFF" });
  } catch {
    await chrome.action.setBadgeBackgroundColor({ color: "#58645e" });
    await chrome.action.setBadgeText({ text: "?" });
  }
}

chrome.proxy.settings.onChange.addListener(refreshBadge);
chrome.runtime.onStartup.addListener(refreshBadge);
chrome.runtime.onInstalled.addListener(refreshBadge);

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== popup) return false;
  if (message?.type === "check-team-proxy") {
    probeTeamProxy(() => controller.read()).then(state => reply({state}), () => reply({state:"unknown"}));
    return true;
  }
  if (!["status", "enable", "disable"].includes(message?.type)) return false;
  controller.dispatch(message).then(
    state => reply({ ok: true, state }),
    () => reply({ ok: false }),
  );
  return true;
});
