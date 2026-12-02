document.getElementById("extension-version").textContent = "v" + chrome.runtime.getManifest().version;

const descriptions = {
  direct: "",
  system: "보호를 켜면 세 AI 사이트를 팀 프록시로 보내고 다른 사이트는 직접 연결합니다.",
  active: "",
  changed: "기존 보호 설정을 해제한 뒤 다시 켜 주세요.",
  migration_failed: "이전 버전의 시연 프록시 설정을 해제하지 못했습니다. 기존 설정을 해제한 뒤 다시 켜 주세요.",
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
let probeRevision = 0;
const checkProxy = document.getElementById("check-proxy");
const proxyStatus = document.getElementById("proxy-status");
const proxyLabels = {
  checking:"연결 확인 중", connected:"프록시 응답 확인", unreachable:"프록시 응답 없음",
  inactive:"보호 꺼짐", unknown:"연결 확인 불가",
};

async function refreshProxy() {
  const attempt = ++probeRevision;
  const anchor = revision;
  let state = kind === "active" ? "checking" : kind === "error" ? "unknown" : "inactive";
  function display() {
    proxyStatus.dataset.state = state;
    proxyStatus.textContent = proxyLabels[state];
    checkProxy.disabled = kind !== "active" || state === "checking";
  }
  display();
  if (state !== "checking") return;
  try {
    const result = await chrome.runtime.sendMessage({type:"check-team-proxy"});
    state = Object.hasOwn(proxyLabels, result?.state) ? result.state : "unknown";
  } catch {
    state = "unknown";
  }
  if (attempt === probeRevision && anchor === revision) display();
}

function render(nextKind) {
  if (kind !== nextKind) confirmation.checked = false;
  kind = nextKind;
  const needsReset = kind === "changed" || kind === "migration_failed";
  const unknown = kind === "error" || needsReset;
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
  recover.textContent = needsReset ? "기존 설정 해제" : "다시 확인";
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
  if (current === revision) {
    render(next);
    void refreshProxy();
  }
}

confirmation.addEventListener("change", () => render(kind));
toggle.addEventListener("click", () => void refresh(kind === "active" ? "disable" : "enable"));
recover.addEventListener("click", () => void refresh(kind === "error" ? "status" : "disable"));
chrome.proxy.settings.onChange.addListener(() => void refresh());
checkProxy.addEventListener("click", () => void refreshProxy());
setInterval(() => { if (kind === "active") void refreshProxy(); }, 15_000);
void refresh();
