export const DASHBOARD_URL = "http://127.0.0.1:8765/";
export const PROVIDERS = ["chatgpt.com", "claude.ai", "gemini.google.com"];

export function protectionController(settings, storage) {
  let tail = Promise.resolve();

  async function readSelection() {
    const {selectedProviders, legacyProxyRemoved} = await storage.get(["selectedProviders", "legacyProxyRemoved"]);
    if (legacyProxyRemoved) return selectedProviders ?? [];

    // clear() removes only this extension's old preference. Chrome restores the underlying proxy.
    const route = await settings.get({incognito: false});
    const ownsRoute = route.levelOfControl === "controlled_by_this_extension";
    const oldActive = ownsRoute && route.value?.mode === "pac_script" && route.value.pacScript?.mandatory === true;
    const active = Array.isArray(selectedProviders)
      ? selectedProviders.some(host => PROVIDERS.includes(host)) : oldActive;
    const selection = active ? PROVIDERS : [];
    await storage.set({selectedProviders: selection});
    if (ownsRoute || Array.isArray(selectedProviders)) await settings.clear({scope: "regular_only"});
    await storage.set({legacyProxyRemoved: true});
    return selection;
  }

  async function execute(type) {
    let selected = await readSelection();
    if (type === "enable" || type === "disable") {
      selected = type === "enable" ? PROVIDERS : [];
      await storage.set({selectedProviders: selected});
    }
    return {kind: selected.length ? "active" : "off", selected};
  }

  // Keep changes and reads ordered, including the one-time upgrade.
  function dispatch(type) {
    const next = tail.then(() => execute(type));
    tail = next.catch(() => {});
    return next;
  }
  return {read: () => dispatch("status"), dispatch};
}
