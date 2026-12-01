document.getElementById("extension-version").textContent = "v" + chrome.runtime.getManifest().version;

const descriptions = {
  direct: "",
  system: "ON으로 전환하면 로컬 데모는 시연 프록시를 거치고 다른 사이트는 직접 연결됩니다.",
  active: "",
  changed: "기존 보호 설정을 해제한 뒤 다시 켜 주세요.",
  conflict: "이 Chrome 프로필에서 별도 프록시를 사용 중입니다.",
  other: "다른 확장 프로그램이 프록시를 관리하고 있습니다.",
  managed: "이 프로필에서는 프록시 설정이 제한되어 있습니다.",
  error: "보호 상태를 확인할 수 없습니다.",
};

const toggle = document.getElementById("toggle");
const toggleText = document.getElementById("toggle-text");
const description = document.getElementById("state-description");
const confirmation = document.getElementById("system-direct");
const systemCheck = document.getElementById("system-check");
const recover = document.getElementById("recover");
let kind;
let revision = 0;

function render(nextKind) {
  if (kind !== nextKind) confirmation.checked = false;
  kind = nextKind;
  const unknown = kind === "error" || kind === "changed";
  const active = kind === "active";
  toggle.dataset.state = unknown ? "unknown" : active ? "on" : "off";
  toggleText.textContent = unknown ? "?" : active ? "ON" : "OFF";
  toggle.setAttribute("aria-checked", String(active));
  toggle.disabled = !(active || kind === "direct" || (kind === "system" && confirmation.checked));
  description.textContent = descriptions[kind];
  description.hidden = !description.textContent;
  systemCheck.hidden = kind !== "system";
  recover.hidden = !unknown;
  recover.disabled = false;
  recover.textContent = kind === "changed" ? "기존 설정 해제" : "다시 확인";
}

async function refresh(type = "status") {
  const current = ++revision;
  toggle.disabled = true;
  recover.disabled = true;
  let next = "error";
  try {
    const result = await chrome.runtime.sendMessage({type, systemDirectConfirmed: confirmation.checked});
    if (result?.ok && Object.hasOwn(descriptions, result.state?.kind)) next = result.state.kind;
  } catch {
    // Chrome can disconnect the worker while the popup is open.
  }
  if (current === revision) render(next);
}

confirmation.addEventListener("change", () => render(kind));
toggle.addEventListener("click", () => void refresh(kind === "active" ? "disable" : "enable"));
recover.addEventListener("click", () => void refresh(kind === "changed" ? "disable" : "status"));
chrome.proxy.settings.onChange.addListener(() => void refresh());
void refresh();
