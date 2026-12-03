// This source compiles to extension/src/routing.mjs for the MV3 service worker.
export type RouteKind =
  | "active" | "direct" | "system" | "changed" | "legacy"
  | "migration_failed" | "other" | "conflict" | "managed";
export type RouteState = {kind: RouteKind};
export type RouteCommand = {type: "status" | "enable" | "disable"; systemDirectConfirmed?: boolean};
export type ProxyHealth = "connected" | "unreachable" | "inactive" | "unknown";

export const DASHBOARD_URL = "http://127.0.0.1:8765/";
export const PROVIDERS = ["chatgpt.com", "claude.ai", "gemini.google.com"];
export const PROXY_HEALTH_URL = "http://n2sf-proxy.test/health";

export async function probeTeamProxy(readRoute: () => Promise<RouteState>, fetchHealth = fetch): Promise<ProxyHealth> {
  const before = await readRoute();
  if (before.kind !== "active") return "inactive";
  let result: ProxyHealth = "unreachable";
  try {
    const response = await fetchHealth(PROXY_HEALTH_URL, {
      credentials:"omit", redirect:"error", referrerPolicy:"no-referrer", cache:"no-store",
      headers:{Accept:"application/json"}, signal:AbortSignal.timeout(3000),
    });
    if (response.ok && response.headers.get("content-type")?.startsWith("application/json")) {
      const data = await response.json();
      if (data?.service === "n2sf-team-proxy" && data.status === "ok") result = "connected";
    }
  } catch {
    // Connectivity is reported separately from Chrome's active routing configuration.
  }
  return (await readRoute()).kind === "active" ? result : "inactive";
}

function pacForHosts(hosts: string[], port: number) {
  return `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, "");
  if (${hosts.map(host => `host === ${JSON.stringify(host)}`).join(" || ")}) {
    return "PROXY 127.0.0.1:${port}";
  }
  return "DIRECT";
}`;
}

export function makePac() {
  return pacForHosts([...PROVIDERS, new URL(PROXY_HEALTH_URL).hostname], 18081);
}

const pac = makePac();

// 0.6 routed only the demo host. Earlier versions embedded the user's selected sites.
const demoHost = "n2sf-demo.test";
const oldProfiles = new Set([pacForHosts([demoHost], 18080)]);
for (let mask = 1; mask < 2 ** PROVIDERS.length; mask++) {
  const selected = PROVIDERS.filter((_, index) => mask & (1 << index));
  oldProfiles.add(pacForHosts([...selected, demoHost], 18080));
}

export function routingState({ levelOfControl, value }: chrome.types.ChromeSettingGetResult<chrome.proxy.ProxyConfig>): RouteState {
  switch (levelOfControl) {
    case "controlled_by_this_extension":
      if (value?.mode === "pac_script" && value.pacScript?.mandatory === true) {
        const data = value.pacScript.data;
        if (data === pac) return { kind: "active" };
        if (data && oldProfiles.has(data)) return { kind: "legacy" };
      }
      return { kind: "changed" };
    case "controlled_by_other_extensions":
      return { kind: "other" };
    case "controllable_by_this_extension":
      if (value?.mode === "direct" || value?.mode === "system") return { kind: value.mode };
      return { kind: "conflict" };
    default:
      return { kind: "managed" };
  }
}

export function proxyController(settings: typeof chrome.proxy.settings, storage: chrome.storage.StorageArea) {
  const readRoute = async () => routingState(await settings.get({ incognito: false }));
  const applyTeamRoute = () => settings.set({
    scope: "regular_only",
    value: { mode: "pac_script", pacScript: { data: pac, mandatory: true } },
  });
  let tail = Promise.resolve();

  async function reconcile(): Promise<RouteState> {
    let state = await readRoute();
    // Retire the old composer guards in any tabs that still have a live extension context.
    const { selectedProviders } = await storage.get("selectedProviders");
    if (selectedProviders !== undefined && (!Array.isArray(selectedProviders) || selectedProviders.length)) {
      await storage.set({ selectedProviders: [] });
    }
    if (state.kind === "legacy") {
      try {
        // Turning on a demo PAC never opted this profile into real HTTPS inspection.
        await settings.clear({scope:"regular_only"});
      } catch (error) {
        if ((await readRoute()).kind === "legacy") return {kind:"migration_failed"};
        throw error;
      }
      state = await readRoute();
      if (state.kind === "legacy") return {kind:"migration_failed"};
    }
    return state;
  }

  async function execute(message: RouteCommand): Promise<RouteState> {
    if (message.type === "disable") {
      const state = await readRoute();
      if (["active", "legacy", "changed"].includes(state.kind)) {
        await settings.clear({ scope: "regular_only" });
      }
      return reconcile();
    }
    const state = await reconcile();
    if (message.type === "enable") {
      if (state.kind !== "system" && state.kind !== "direct") return state;
      if (state.kind === "system" && message.systemDirectConfirmed !== true) return state;
      await applyTeamRoute();
    } else if (message.type === "status") {
      return state;
    } else {
      throw new Error("unknown_command");
    }
    return reconcile();
  }

  // Serialize user commands, proxy change events and startup/update reconciliation.
  function dispatch(message: RouteCommand) {
    const next = tail.then(() => execute(message));
    tail = next.then(() => {}, () => {});
    return next;
  }
  return { read: () => dispatch({ type: "status" }), dispatch };
}
