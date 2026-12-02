import {DASHBOARD_URL, PROVIDERS} from './routing.mjs';
import {isDecisionPort} from './gemini-server.mjs';

const prefix = 'audit-pending:';
const grantPrefix = 'audit-grant:';
const grantLifetime = 7 * 24 * 60 * 60 * 1000;
const uuid4 = /^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;
const reasons = new Set(['public_approved', 'shared_code', 'restricted_key',
  'public_unconfirmed', 'unsupported_input', 'mask_unconfirmed',
  'server_allowed', 'server_masked', 'server_blocked', 'server_held', 'server_unavailable',
  'notice_send_requested', 'notice_not_allowed', 'notice_unconfirmed',
  'draft_changed', 'composer_interrupted']);
const storage = chrome.storage.local;
let serial = Promise.resolve();
let lastRelink = 0;

export async function rememberObservationGrant(requestId, provider, port, token) {
  await storage.set({[grantPrefix + requestId]:{provider, port, token, expiresAt:Date.now() + grantLifetime}});
  // A draft change can enqueue the actual outcome before the verdict arrives.
  serial = serial.then(flush).catch(() => {});
}

function isDashboardPage(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith(DASHBOARD_URL)) return false;
  const url = new URL(rawUrl);
  return url.origin + url.pathname === DASHBOARD_URL;
}

function isDecisionId(value) {
  return typeof value === 'string' && value.length === 36 && uuid4.test(value);
}

async function notifyDashboard(type) {
  const tabs = await chrome.tabs.query({url: 'http://127.0.0.1/*'});
  await Promise.allSettled(tabs.filter(tab => isDashboardPage(tab.url))
    .map(tab => chrome.tabs.sendMessage(tab.id, {type}, {frameId:0})));
}

async function postObservation(endpoint, header, token, record) {
  const response = await fetch(endpoint, {
    method:'POST', headers:{'Content-Type':'application/json', [header]:token},
    body:JSON.stringify(record), credentials:'omit', redirect:'error', referrerPolicy:'no-referrer',
    cache:'no-store', signal:AbortSignal.timeout(3000),
  });
  if (!response.ok) return response.status;
  const receipt = await response.json();
  return receipt.id === record.request_id && typeof receipt.created === 'boolean' ? 200 : 502;
}

async function flush() {
  const entries = await storage.get(null);
  const pending = Object.entries(entries).filter(([key]) => key.startsWith(prefix));
  const now = Date.now();
  const expired = Object.keys(entries).filter(key => key.startsWith(grantPrefix) && entries[key].expiresAt <= now);
  if (expired.length) await storage.remove(expired);
  if (!pending.length) {
    await chrome.alarms.clear('audit-retry');
    return;
  }
  if (!await chrome.alarms.get('audit-retry')) {
    chrome.alarms.create('audit-retry', {periodInMinutes:1});
  }
  let {observerToken} = await chrome.storage.session.get('observerToken');
  let needsDashboard = false;
  let dashboardUnavailable = false;
  let committed = false;
  try {
    for (const [key, record] of pending) {
      const grantKey = grantPrefix + record.decision_request_id;
      const grant = entries[grantKey];
      if (grant?.provider === record.provider && grant.expiresAt > now && isDecisionPort(grant.port)) {
        let status;
        try {
          status = await postObservation(`http://127.0.0.1:${grant.port}/browser-observations`,
            'X-N2SF-Observation-Token', grant.token, record);
        } catch {
          // A lost receipt is safe to retry with the original observation ID.
        }
        if (status === 200) {
          await storage.remove([key, grantKey]);
          committed = true;
          continue;
        }
        if (status === 401) await storage.remove(grantKey);
        // The dashboard can accept the same ID during a decision server outage.
        // Payload conflicts stay queued on the original endpoint for recovery.
        if (status !== 401 && status !== 404 && !(status == null || status >= 500)) continue;
        if (!observerToken && status !== 401 && status !== 404) continue;
      }
      if (!observerToken) {
        needsDashboard = true;
        continue;
      }
      if (dashboardUnavailable) continue;
      let status;
      try {
        status = await postObservation(new URL('api/browser-observations', DASHBOARD_URL),
          'X-N2SF-Observer', observerToken, record);
      } catch {
        dashboardUnavailable = true;
        continue;
      }
      if (status === 401) {
        await chrome.storage.session.remove('observerToken');
        observerToken = undefined;
        needsDashboard = true;
      }
      if (status >= 500 || status === 429) dashboardUnavailable = true;
      if (status !== 200) continue;
      await storage.remove(grant ? [key, grantKey] : key);
      committed = true;
    }
  } finally {
    if (committed) await notifyDashboard('audit-committed');
    if (needsDashboard && Date.now() - lastRelink > 10000) {
      lastRelink = Date.now();
      await notifyDashboard('audit-relink');
    }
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
  const {decisionRequestId, originalDecisionRequestId} = message;
  if (reporting && decisionRequestId !== undefined && !isDecisionId(decisionRequestId)) return false;
  if (reporting && originalDecisionRequestId !== undefined &&
      (!decisionRequestId || !isDecisionId(originalDecisionRequestId) ||
       originalDecisionRequestId.toLowerCase() === decisionRequestId.toLowerCase())) {
    return false;
  }
  // Save each event immediately, even when a previous request is waiting on the server.
  const id = crypto.randomUUID();
  const write = linking ? chrome.storage.session.set({observerToken:message.token}) :
    storage.set({[prefix + id]:{
      request_id:id, observed_at:new Date().toISOString(), provider:url.hostname, reason:message.reason,
      ...(decisionRequestId ? {decision_request_id:decisionRequestId} : {}),
      ...(originalDecisionRequestId ? {original_decision_request_id:originalDecisionRequestId} : {}),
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
