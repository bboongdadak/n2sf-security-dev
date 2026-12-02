document.getElementById("extension-version").textContent = "v" + chrome.runtime.getManifest().version;
const toggle = document.getElementById("toggle");
const toggleText = document.getElementById("toggle-text");
const description = document.getElementById("state-description");
const recover = document.getElementById("recover");
let kind = "error";
let revision = 0;

async function refresh(type = "status") {
  const current = ++revision;
  toggle.disabled = true;
  recover.disabled = true;
  let next = "error";
  try {
    const result = await chrome.runtime.sendMessage({type});
    if (result?.ok && ["active", "off"].includes(result.state?.kind)) next = result.state.kind;
  } catch {
    // Chrome can disconnect the worker while the popup is open.
  }
  if (current !== revision) return;
  kind = next;
  const active = kind === "active";
  const unknown = kind === "error";
  toggle.dataset.state = unknown ? "unknown" : active ? "on" : "off";
  toggleText.textContent = unknown ? "?" : active ? "ON" : "OFF";
  toggle.setAttribute("aria-checked", String(active));
  toggle.disabled = unknown;
  description.hidden = !unknown;
  if (unknown) description.textContent = "보호 상태를 확인할 수 없습니다.";
  recover.hidden = !unknown;
  recover.disabled = false;
}

toggle.addEventListener("click", () => void refresh(kind === "active" ? "disable" : "enable"));
recover.addEventListener("click", () => void refresh());
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.selectedProviders) void refresh();
});
void refresh();
