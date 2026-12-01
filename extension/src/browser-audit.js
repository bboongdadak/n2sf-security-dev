import {DASHBOARD_URL, PROVIDERS} from './routing.mjs';

const prefix = 'audit-pending:';
const reasons = new Set(['public_approved', 'shared_code', 'restricted_key',
  'public_unconfirmed', 'unsupported_input', 'mask_unconfirmed',
  'server_allowed', 'server_masked', 'server_blocked', 'server_held', 'server_unavailable',
  'draft_changed', 'composer_interrupted']);
const storage = chrome.storage.local;
let serial = Promise.resolve();
let lastRelink = 0;

function isDashboardPage(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith(DASHBOARD_URL)) return false;
  const url = new URL(rawUrl);
  return url.origin + url.pathname === DASHBOARD_URL;
}

async function notifyDashboard(type) {
  const tabs = await chrome.tabs.query({url: 'http://127.0.0.1/*'});
  await Promise.allSettled(tabs.filter(tab => isDashboardPage(tab.url))
    .map(tab => chrome.tabs.sendMessage(tab.id, {type}, {frameId:0})));
}

async function flush() {
  const entries = await storage.get(null);
  const pending = Object.entries(entries).filter(([key]) => key.startsWith(prefix));
  if (!pending.length) {
    await chrome.alarms.clear('audit-retry');
    return;
  }
  if (!await chrome.alarms.get('audit-retry')) {
    chrome.alarms.create('audit-retry', {periodInMinutes:1});
  }
  const {observerToken} = await chrome.storage.session.get('observerToken');
  if (!observerToken) {
    if (Date.now() - lastRelink > 10000) {
      lastRelink = Date.now();
      await notifyDashboard('audit-relink');
    }
    return;
  }
  let committed = false;
  try {
    for (const [key, record] of pending) {
      const response = await fetch(new URL('api/browser-observations', DASHBOARD_URL), {
        method:'POST', headers:{'Content-Type':'application/json', 'X-N2SF-Observer':observerToken},
        body:JSON.stringify(record), credentials:'omit', redirect:'error', cache:'no-store',
        signal:AbortSignal.timeout(3000),
      });
      if (response.status === 401) {
        await chrome.storage.session.remove('observerToken');
        await notifyDashboard('audit-relink');
      }
      if (!response.ok) break;
      const receipt = await response.json();
      if (receipt.id !== record.request_id || typeof receipt.created !== 'boolean') break;
      await storage.remove(key);
      committed = true;
    }
  } finally {
    if (committed) await notifyDashboard('audit-committed');
  }
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab || sender.tab.incognito ||
      typeof sender.url !== 'string') return false;
  const url = new URL(sender.url);
  const linking = message?.type === 'audit-link' && isDashboardPage(sender.url) &&
    typeof message.token === 'string' && /^[a-f0-9]{64}$/.test(message.token);
  const reporting = message?.type === 'browser-decision' && reasons.has(message.reason) &&
    PROVIDERS.includes(url.hostname) && url.origin === 'https://' + url.hostname;
  if (!linking && !reporting) return false;
  const decisionRequestId = message.decisionRequestId;
  if (reporting && decisionRequestId !== undefined &&
      (typeof decisionRequestId !== 'string' || decisionRequestId.length !== 36 ||
       !/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(decisionRequestId))) {
    return false;
  }
  // Save each event immediately, even when a previous request is waiting on the server.
  const id = crypto.randomUUID();
  const write = linking ? chrome.storage.session.set({observerToken:message.token}) :
    storage.set({[prefix + id]:{
      request_id:id, observed_at:new Date().toISOString(), provider:url.hostname, reason:message.reason,
      ...(decisionRequestId ? {decision_request_id:decisionRequestId} : {}),
    }});
  serial = Promise.all([serial, write]).then(flush).then(
    () => reply({ok:true}), () => reply({ok:false})
  ).catch(() => {});
  return true;
});

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'audit-retry') serial = serial.then(flush).catch(() => {});
});
chrome.runtime.onStartup.addListener(() => { serial = serial.then(flush).catch(() => {}); });
