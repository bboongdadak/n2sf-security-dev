import { proxyController } from "./routing.mjs";
import "./notice-worker.js";
import "./browser-audit.js";

const controller = proxyController(chrome.proxy.settings, chrome.storage.local);
const popup = chrome.runtime.getURL("src/popup.html");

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
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== popup) return false;
  if (!["status", "enable", "disable"].includes(message?.type)) return false;
  controller.dispatch(message).then(
    state => reply({ ok: true, state }),
    () => reply({ ok: false }),
  );
  return true;
});
