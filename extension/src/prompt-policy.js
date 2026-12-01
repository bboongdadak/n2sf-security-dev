// Loaded in the extension's isolated world. This local policy applies only to the text demo.
globalThis.n2sfPromptPolicy = Object.freeze({
  assess(text) {
    const masked = '공유 코드 [마스킹됨]';
    if (typeof text !== 'string' || text.length > 8192) return {action: 'HOLD'};
    if (/-----BEGIN (?:ENCRYPTED |RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----/.test(text)) {
      return {action: 'BLOCK'};
    }
    if (text === '새빛 프로젝트의 공개 일정은 12월 20일입니다.' || text === masked) {
      return {action: 'ALLOW'};
    }
    // Use the full input, including trailing line breaks, just as the gateway does.
    if (text.length === '공유 코드 DEMO-1234'.length && /^공유 코드 DEMO-[0-9]{4}$/.test(text)) {
      return {action: 'MASK', replacement: masked};
    }
    return {action: 'HOLD'};
  },
});
