import { DEFAULT_DECISION_PORT, isDecisionPort } from "./gemini-server.mjs";

const portForm = document.getElementById("gemini-server-form");
const portInput = document.getElementById("gemini-port");
const resetPort = document.getElementById("reset-port");
const savePort = document.getElementById("save-port");
const endpoint = document.getElementById("gemini-endpoint");
const portStatus = document.getElementById("gemini-server-status");

async function updatePort(port) {
  const saving = port !== undefined;
  portInput.disabled = savePort.disabled = resetPort.disabled = true;
  portStatus.textContent = saving ? "저장 중…" : "";
  try {
    const command = saving ? {type:"set-gemini-server", port} : {type:"get-gemini-server"};
    const result = await chrome.runtime.sendMessage(command);
    if (result?.development === false) {
      portForm.hidden = true;
      endpoint.textContent = "로컬 포트는 압축해제된 개발용 확장에서 변경할 수 있습니다.";
      return;
    }
    if (result?.development === true) portForm.hidden = false;
    if (!result?.ok || !isDecisionPort(result.port)) throw new Error();
    portInput.value = String(result.port);
    endpoint.textContent = `현재 주소  http://127.0.0.1:${result.port}/decisions · 최대 25초 대기`;
    portInput.removeAttribute("aria-invalid");
    portStatus.textContent = saving ? "저장했습니다." : "";
  } catch {
    if (!saving) endpoint.textContent = "현재 주소를 확인할 수 없습니다.";
    portStatus.textContent = saving ? "설정을 저장하지 못했습니다. 다시 시도해 주세요." : "";
  } finally {
    portInput.disabled = savePort.disabled = resetPort.disabled = false;
  }
}

portForm.addEventListener("submit", event => {
  event.preventDefault();
  const port = Number(portInput.value);
  if (!/^[0-9]{4,5}$/.test(portInput.value) || !isDecisionPort(port)) {
    portInput.setAttribute("aria-invalid", "true");
    portStatus.textContent = "1024~65535 사이의 정수를 입력하세요.";
    portInput.focus();
    return;
  }
  void updatePort(port);
});
resetPort.addEventListener("click", () => void updatePort(DEFAULT_DECISION_PORT));
void updatePort();
