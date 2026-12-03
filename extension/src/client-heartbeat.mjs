import {DASHBOARD_URL, routingState} from "./routing.mjs";
import {requestDashboardGrant} from "./dashboard-pages.mjs";

const alarmName = "n2sf-client-heartbeat";
const installationKey = "n2sfClientInstallation";

export function watchClientConnection(chrome) {
  let pending;
  async function send() {
    const {observerToken} = await chrome.storage.session.get("observerToken");
    if (!observerToken) return requestDashboardGrant(chrome.tabs);
    if (!(await chrome.alarms.get(alarmName))) {
      await chrome.alarms.create(alarmName, {periodInMinutes:1});
    }
    let id = (await chrome.storage.local.get(installationKey))[installationKey];
    if (!id) {
      id = crypto.randomUUID();
      await chrome.storage.local.set({[installationKey]:id});
    }
    let protection = "unknown";
    try {
      const {kind} = routingState(await chrome.proxy.settings.get({incognito:false}));
      if (kind === "active") protection = "on";
      if (kind === "system" || kind === "direct") protection = "off";
    } catch {
      // Extension liveness can be reported even if Chrome cannot read the routing setting.
    }
    const response = await fetch(new URL("api/browser-heartbeat", DASHBOARD_URL), {
      method:"POST", credentials:"omit", redirect:"error", cache:"no-store", referrerPolicy:"no-referrer",
      headers:{"Content-Type":"application/json","X-N2SF-Observer":observerToken},
      body:JSON.stringify({installation_id:id,version:chrome.runtime.getManifest().version,protection}),
      signal:AbortSignal.timeout(3000),
    });
    if (response.status === 401) await requestDashboardGrant(chrome.tabs);
  }
  function report() {
    // A heartbeat is useful only while this worker is live. Never queue old reports for replay.
    pending ??= send().catch(() => {}).finally(() => {pending = undefined;});
    return pending;
  }
  chrome.alarms.onAlarm.addListener(alarm => {if (alarm.name === alarmName) void report();});
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "session" && changes.observerToken?.newValue) void Promise.resolve(pending).then(report);
  });
  chrome.proxy.settings.onChange.addListener(report);
  void report();
}
