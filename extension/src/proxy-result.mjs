import {PROVIDERS} from "./routing.mjs";

const filter = {
  urls: [
    "https://chatgpt.com/backend-api/conversation*",
    "https://chatgpt.com/backend-api/f/conversation*",
    "https://claude.ai/api/organizations/*/chat_conversations/*/completion*",
    "https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate*",
    "https://gemini.google.com/u/*/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate*",
  ],
  types:["xmlhttprequest"],
};

function isChatRequest(details) {
  const url = new URL(details.url);
  return details.tabId >= 0 && details.frameId === 0 && details.documentId &&
    details.method === "POST" && details.initiator === url.origin &&
    PROVIDERS.includes(url.hostname) && url.origin === "https://" + url.hostname;
}

export function proxyResult(headers) {
  const fields = {};
  for (const header of headers ?? []) {
    const name = header.name.toLowerCase();
    if (!["x-n2sf-action", "x-n2sf-reason", "x-n2sf-request-id", "x-n2sf-outcome"].includes(name)) continue;
    if (name in fields || typeof header.value !== "string") return null;
    fields[name] = header.value;
  }
  const action = fields["x-n2sf-action"];
  const outcome = fields["x-n2sf-outcome"];
  const reasonCode = fields["x-n2sf-reason"];
  const rawId = fields["x-n2sf-request-id"] ?? "";
  const requestId = rawId.toLowerCase().replace(
    /^([0-9a-f]{8})([0-9a-f]{4})(4[0-9a-f]{3})([89ab][0-9a-f]{3})([0-9a-f]{12})$/, "$1-$2-$3-$4-$5");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(requestId) ||
      !/^[a-z][a-z0-9_]{0,95}$/.test(reasonCode ?? "")) return null;
  if (["BLOCK", "HOLD", "ALLOW", "MASK"].includes(action) && outcome === "NOT_FORWARDED" ||
      ["ALLOW", "MASK"].includes(action) && outcome === "UPSTREAM_RESPONDED") {
    return {action, outcome, reasonCode, requestId};
  }
  return null;
}

export function listenForProxyResults(webRequest, tabs, routeActive) {
  function tellDocument(details, message) {
    return tabs.sendMessage(details.tabId, {...message, networkId:details.requestId},
      {documentId:details.documentId}).catch(() => {});
  }
  // Capture the originating page's conversation before a long decision can finish.
  webRequest.onBeforeRequest.addListener(details => {
    if (isChatRequest(details)) void routeActive().then(active => {
      if (active) return tellDocument(details, {type:"proxy-notice-start"});
    }).catch(() => {});
  }, filter);
  webRequest.onHeadersReceived.addListener(details => {
    if (!isChatRequest(details) || details.fromCache) return;
    void routeActive().then(active => {
      if (!active) return;
      const result = proxyResult(details.responseHeaders);
      if (result) return tellDocument(details, {type:"proxy-notice-result", result});
    }).catch(() => {});
  }, filter, ["responseHeaders"]);
}
