export const DEMO_URL = "http://n2sf-demo.test:18000/";
export const DASHBOARD_URL = "http://127.0.0.1:8765/";
export const PROVIDERS = ["chatgpt.com", "claude.ai", "gemini.google.com"];

// PAC executes in Chrome's proxy resolver, separately from the extension worker.
function canonicalServices(selected) {
  if (!Array.isArray(selected) || selected.some(host => !PROVIDERS.includes(host))) {
    throw new Error("unknown_service");
  }
  return PROVIDERS.filter(host => selected.includes(host));
}

function pacForHosts(hosts) {
  return `function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, "");
  if (${hosts.map(host => `host === ${JSON.stringify(host)}`).join(" || ")}) {
    return "PROXY 127.0.0.1:18080";
  }
  return "DIRECT";
}`;
}

const demoHost = new URL(DEMO_URL).hostname;
export function makePac() {
  return pacForHosts([demoHost]);
}

const pac = makePac();

// Version 0.1 encoded the user's selection in the PAC itself.
const oldProfiles = new Map();
for (let mask = 1; mask < 2 ** PROVIDERS.length; mask++) {
  const selected = PROVIDERS.filter((_, index) => mask & (1 << index));
  oldProfiles.set(pacForHosts([...selected, demoHost]), selected);
}

export function routingState({ levelOfControl, value }) {
  switch (levelOfControl) {
    case "controlled_by_this_extension":
      if (value?.mode === "pac_script" && value.pacScript?.mandatory === true) {
        const data = value.pacScript.data;
        if (data === pac) return { kind: "active" };
        if (oldProfiles.has(data)) return { kind: "legacy", selected: oldProfiles.get(data) };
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

export function proxyController(settings, storage) {
  const readRoute = async () => routingState(await settings.get({ incognito: false }));
  const applyDemoRoute = () => settings.set({
    scope: "regular_only",
    value: { mode: "pac_script", pacScript: { data: pac, mandatory: true } },
  });
  const saveServices = selectedProviders => storage.set({ selectedProviders });
  let tail = Promise.resolve();

  async function reconcile() {
    let state = await readRoute();
    if (state.kind === "legacy") {
      // Record the old selection first so an interrupted upgrade can be retried.
      try {
        await saveServices(state.selected);
        await applyDemoRoute();
      } catch (error) {
        // A failed upgrade must not leave the old site-wide block in place.
        if ((await readRoute()).kind === "legacy") await settings.clear({ scope: "regular_only" });
        throw error;
      }
      state = await readRoute();
      if (state.kind === "legacy") throw new Error("migration_failed");
    }
    const { selectedProviders: stored } = await storage.get("selectedProviders");
    const selected = state.kind === "active" && Array.isArray(stored)
      ? PROVIDERS.filter(host => stored.includes(host)) : [];
    if (!Array.isArray(stored) || stored.length !== selected.length ||
        stored.some((host, index) => host !== selected[index])) {
      await saveServices(selected);
    }
    return state.kind === "active" ? { ...state, selected } : state;
  }

  async function execute(message) {
    const state = await reconcile();
    if (message.type === "disable") {
      if (state.kind !== "active" && state.kind !== "changed") return state;
      await settings.clear({ scope: "regular_only" });
    } else if (message.type === "enable" || message.type === "select") {
      if (message.type === "select" && state.kind !== "active") return state;
      if (message.type === "enable") {
        if (state.kind !== "system" && state.kind !== "direct") return state;
        if (state.kind === "system" && message.systemDirectConfirmed !== true) return state;
        await applyDemoRoute();
      }
      if ((await readRoute()).kind === "active") await saveServices(message.selected);
    } else if (message.type === "status") {
      return state;
    } else {
      throw new Error("unknown_command");
    }
    return reconcile();
  }

  // Serialize user commands, proxy change events and startup/update reconciliation.
  function dispatch(message) {
    const next = tail.then(async () => {
      const command = message.type === "enable" || message.type === "select"
        ? { ...message, selected: canonicalServices(message.selected ?? []) } : message;
      try {
        return await execute(command);
      } catch (error) {
        // A failed Chrome operation cannot establish an active service selection.
        await saveServices([]);
        throw error;
      }
    });
    tail = next.catch(() => {});
    return next;
  }
  return { read: () => dispatch({ type: "status" }), dispatch };
}
