import {DASHBOARD_URL} from "./routing.mjs";

let lastRelink = 0;

export function isDashboardPage(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.startsWith(DASHBOARD_URL)) return false;
  const url = new URL(rawUrl);
  return url.origin + url.pathname === DASHBOARD_URL;
}

export async function notifyDashboard(tabs, type) {
  const candidates = await tabs.query({url: "http://127.0.0.1/*"});
  await Promise.allSettled(candidates.filter(tab => isDashboardPage(tab.url))
    .map(tab => tabs.sendMessage(tab.id, {type}, {frameId: 0})));
}

export async function requestDashboardGrant(tabs) {
  if (Date.now() - lastRelink <= 10000) return;
  lastRelink = Date.now();
  await notifyDashboard(tabs, "audit-relink");
}
