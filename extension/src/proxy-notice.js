// Passive notices from the extension worker; never read a draft or submit a form.
(() => {
  const layout = {
    editor: '#prompt-textarea, [contenteditable="true"][role="textbox"], .tiptap[contenteditable="true"], rich-textarea [contenteditable="true"]',
    area: 'form, [data-testid="composer"], [data-type="unified-composer"], [data-testid="chat-input-container"], input-container, input-area-v2, .input-area',
  };
  const notices = globalThis.createN2sfChatResults(layout);
  const pending = new Map();
  const reasons = {
    qwen_confidential: "원문이 기밀(C) 등급입니다.",
    qwen_sensitive_blocked: "원문이 민감(S) 등급입니다.",
    original_grade_restricted: "원문의 보안등급이 전송 기준을 초과합니다.",
    qwen_combination_unverified: "정보결합 결과 또는 전송 권한을 확인할 수 없습니다.",
    qwen_combination_provider_missing: "정보결합 평가 결과를 받을 수 없습니다.",
    permission_denied: "이 목적지로 보낼 권한이 없습니다.",
    permission_unverified: "전송 권한을 확인할 수 없습니다.",
    unsupported_input: "현재 지원하는 채팅 형식을 확인할 수 없습니다.",
  };
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== chrome.runtime.id || sender.tab || typeof message?.networkId !== "string") return;
    if (message.type === "proxy-notice-start") {
      if (pending.size >= 32) pending.delete(pending.keys().next().value);
      pending.set(message.networkId, location.href);
      return;
    }
    if (message.type !== "proxy-notice-result") return;
    const from = pending.get(message.networkId);
    pending.delete(message.networkId);
    if (from !== location.href) return;
    const areas = new Set([...document.querySelectorAll(layout.editor)]
      .filter(editor => editor.getClientRects().length &&
        !editor.closest('nav, aside, dialog, [role="dialog"], [hidden], [inert], [aria-hidden="true"]'))
      .map(editor => editor.closest(layout.area) || editor));
    if (areas.size !== 1) return;
    const result = message.result;
    const reason = Object.hasOwn(reasons, result.reasonCode) ? reasons[result.reasonCode] : result.reasonCode;
    const explanation = reason + " · 요청 " + result.requestId;
    const failed = result.outcome === "NOT_FORWARDED" && ["ALLOW", "MASK"].includes(result.action);
    const outcome = failed ? "proxy_stopped" : "proxy_" + result.action.toLowerCase();
    notices.add([...areas][0], {...result, explanation}, outcome, from);
  });
})();
