import { PROVIDERS } from "./routing.mjs";

const descriptions = {
  direct: ["보호 꺼짐", "보호를 켜면 로컬 데모와 선택한 서비스의 메시지 검사를 사용할 수 있습니다."],
  system: ["보호 꺼짐", "Chrome이 시스템 네트워크 설정을 사용 중입니다. 켜면 로컬 데모는 시연 프록시로, 그 밖의 사이트는 직접 연결됩니다."],
  active: ["보호 경로 사용 중", "LLM 사이트는 직접 연결합니다. 로컬 데모만 시연 프록시를 거칩니다."],
  changed: ["확장 설정 확인 필요", "이 확장의 기존 설정이 현재 버전과 다릅니다. 해제한 다음 다시 켜세요."],
  conflict: ["기존 프록시 사용 중", "현재 프로필에 별도 프록시 설정이 있습니다. 직접 연결하는 테스트 프로필에서 사용하세요."],
  other: ["다른 확장이 프록시 관리 중", "현재 프로필의 프록시 설정은 해당 확장에서 관리합니다."],
  managed: ["프록시 변경 제한", "이 프로필에서는 확장이 네트워크 설정을 변경할 수 없습니다."],
  error: ["설정 확인 실패", "Chrome에서 프록시 설정을 읽거나 변경하지 못했습니다. 다시 확인해 주세요."],
};

const title = document.getElementById("status-title");
const description = document.getElementById("state-description");
const toggle = document.getElementById("toggle");
const acknowledgement = document.getElementById("system-direct");
const fieldset = document.getElementById("providers");
const apply = document.getElementById("apply");
let applied = [];
const boxes = PROVIDERS.map(host => {
  const box = document.createElement("input");
  box.type = "checkbox";
  box.value = host;
  box.checked = false;
  const label = document.createElement("label");
  label.append(box, host);
  fieldset.append(label);
  return box;
});
function selected() {
  return boxes.filter(box => box.checked).map(box => box.value);
}
let kind = "loading";
let busy = false;
let revision = 0;

function draw(state) {
  if (state !== kind) acknowledgement.checked = false;
  kind = state;
  const canRelease = state === "active" || state === "changed";
  const [heading, detail] = descriptions[state];
  title.textContent = heading;
  description.textContent = state === "active" ? detail + " 메시지 검사 대상 " + applied.length + "곳." : detail;
  document.getElementById("system-check").hidden = state !== "system";
  toggle.textContent = canRelease ? "보호 끄기" : state === "error" ? "다시 확인" : "보호 켜기";
  toggle.disabled = busy || !(canRelease || state === "direct" || state === "error" ||
    (state === "system" && acknowledgement.checked));
  fieldset.disabled = busy || !["active", "direct", "system"].includes(state);
  apply.hidden = state !== "active" || applied.join() === selected().join();
  apply.disabled = busy;
}

async function refresh(type = "status") {
  const current = ++revision;
  busy = true;
  toggle.disabled = true;
  apply.disabled = true;
  fieldset.disabled = true;
  let nextKind = "error";
  try {
    const result = await chrome.runtime.sendMessage({
      type, systemDirectConfirmed: acknowledgement.checked, selected: selected(),
    });
    if (current !== revision) return;
    if (result?.ok && Object.hasOwn(descriptions, result.state?.kind)) {
      nextKind = result.state.kind;
      if (nextKind === "active") {
        applied = result.state.selected;
        boxes.forEach(box => { box.checked = applied.includes(box.value); });
      }
    }
  } catch {
    // Only present a known state when Chrome confirms it.
  }
  if (current !== revision) return;
  busy = false;
  draw(nextKind);
}

acknowledgement.addEventListener("change", () => draw(kind));
fieldset.addEventListener("change", () => draw(kind));
apply.addEventListener("click", () => void refresh("select"));
toggle.addEventListener("click", () => {
  if (kind === "error") void refresh();
  else void refresh(kind === "active" || kind === "changed" ? "disable" : "enable");
});
chrome.proxy.settings.onChange.addListener(() => void refresh());
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.selectedProviders) void refresh();
});
void refresh();
