import { PROVIDERS } from './routing.mjs';
import { DEFAULT_DECISION_PORT, isDecisionPort } from './gemini-server.mjs';

const defaultEndpoint = 'http://127.0.0.1:18001/decisions';
const maxPromptLength = 8192;
const maxResponseBytes = 64 * 1024;
const actions = new Set(['ALLOW', 'MASK', 'BLOCK', 'HOLD']);
const responseKeys = new Set(['request_id', 'action', 'reason_code', 'masked_prompt']);

export function providerOrigin(sender, extensionId) {
  if (sender.id !== extensionId || sender.frameId !== 0 || !Number.isInteger(sender.tab?.id) ||
      sender.tab.id < 0 || sender.tab.incognito || typeof sender.url !== 'string') return null;
  try {
    const url = new URL(sender.url);
    if (!PROVIDERS.includes(url.hostname) || url.origin !== 'https://' + url.hostname ||
        url.username || url.password || (sender.origin && sender.origin !== url.origin)) return null;
    return url.origin;
  } catch {
    return null;
  }
}

async function readDecision(response) {
  if (!response.body || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !==
      'application/json') throw new Error('invalid_decision');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  let length = 0;
  let json = '';
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxResponseBytes) {
        void reader.cancel().catch(() => {});
        throw new Error('invalid_decision');
      }
      json += decoder.decode(value, {stream:true});
    }
    return JSON.parse(json + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

function validateDecision(data, requestId, prompt) {
  const invalid = {requestId, action:'HOLD', reason_code:'invalid_decision'};
  if (!data || typeof data !== 'object' || Array.isArray(data) ||
      Object.keys(data).some(key => !responseKeys.has(key)) || !actions.has(data.action) ||
      typeof data.reason_code !== 'string' || !data.reason_code.length || data.reason_code.length > 80 ||
      /[^a-zA-Z0-9_.-]/.test(data.reason_code) ||
      (Object.hasOwn(data, 'request_id') && data.request_id !== requestId)) return invalid;
  const result = {requestId, action:data.action, reason_code:data.reason_code};
  if (data.action !== 'MASK') return data.masked_prompt == null ? result : invalid;
  const replacement = data.masked_prompt;
  if (typeof replacement !== 'string' || !replacement.trim() || replacement.length > maxPromptLength ||
      replacement.includes(prompt)) return invalid;
  return {...result, replacement};
}

export async function fetchVerdict({port, origin, requestId, prompt, conversationId}, signal, fetchDecision = fetch,
  rememberObservationGrant) {
  const endpoint = port === DEFAULT_DECISION_PORT ? defaultEndpoint : `http://127.0.0.1:${port}/decisions`;
  const response = await fetchDecision(endpoint, {
    method:'POST', headers:{'Content-Type':'application/json', Accept:'application/json'},
    body:JSON.stringify({request_id:requestId, destination:origin, prompt, conversation_id:conversationId}),
    credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', cache:'no-store', signal,
  });
  if (!response.ok) return {requestId, action:'HOLD', reason_code:'decision_unavailable'};
  try {
    const verdict = validateDecision(await readDecision(response), requestId, prompt);
    if (verdict.reason_code !== 'invalid_decision') {
      const grades = {};
      for (const stage of ['original', 'effective', 'replacement']) {
        const value = response.headers.get('X-N2SF-Grade-' + stage);
        if (['C','S','O'].includes(value)) grades[stage] = value;
      }
      if (Object.keys(grades).length) verdict.grades = grades;
    }
    const token = response.headers.get('X-N2SF-Observation-Token');
    if (rememberObservationGrant && token?.length === 64 && /^[a-f0-9]+$/.test(token)) {
      // A delayed audit write must not hold a prompt past the decision deadline.
      void Promise.resolve()
        .then(() => rememberObservationGrant(requestId, new URL(origin).hostname, port, token))
        .catch(() => {});
    }
    return verdict;
  } catch {
    return {requestId, action:'HOLD', reason_code:'invalid_decision'};
  }
}

// Chrome supplies the sender URL. The optional conversation ID is a lookup
// hint; only the server can verify the session and the user's permissions.
function conversationHint(url) {
  const {hostname, pathname} = new URL(url);
  if (hostname === 'gemini.google.com') return /^\/app\/([0-9a-f]{16})\/?$/.exec(pathname)?.[1];
  const prefix = hostname === 'chatgpt.com' ? '/c/' : '/chat/';
  if (!pathname.startsWith(prefix)) return undefined;
  return /^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\/?$/i.exec(pathname.slice(prefix.length))?.[1];
}

export function createDecisionListener({
  extensionId, isProtected, fetchDecision = fetch, rememberObservationGrant,
  getDecisionServer = () => ({port:DEFAULT_DECISION_PORT, revision:null}),
}) {
  return (message, sender, reply) => {
    if (message?.type !== 'inspect-prompt') return false;
    const origin = providerOrigin(sender, extensionId);
    if (!origin) return false;
    const {requestId, prompt} = message;
    if (typeof requestId !== 'string' || requestId.length !== 36 ||
        !/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(requestId)) {
      reply({action:'HOLD', reason_code:'unsupported_input'});
      return false;
    }
    if (typeof prompt !== 'string' || !prompt.trim() || prompt.length > maxPromptLength) {
      reply({requestId, action:'HOLD', reason_code:'unsupported_input'});
      return false;
    }
    const hold = {requestId, action:'HOLD', reason_code:'decision_unavailable'};
    const timeout = {requestId, action:'HOLD', reason_code:'decision_timeout'};
    async function inspect() {
      const hostname = new URL(origin).hostname;
      const now = Date.now();
      const expiresAt = Number.isSafeInteger(message.expiresAt)
        ? Math.min(message.expiresAt, now + 25_000) : now + 25_000;
      if (expiresAt <= now) return timeout;
      const abort = new AbortController();
      const expired = () => abort.signal.aborted || Date.now() >= expiresAt;
      let timer;
      const deadline = new Promise(resolve => {
        timer = setTimeout(() => { resolve(timeout); abort.abort(); }, expiresAt - now);
      });
      async function inspectDraft() {
        if (!await isProtected(hostname)) return hold;
        if (expired()) return timeout;
        const server = await getDecisionServer();
        const port = server?.port;
        if (!isDecisionPort(port)) return hold;
        if (expired()) return timeout;
        const input = {port, origin, requestId, prompt, conversationId:conversationHint(sender.url)};
        const verdict = await fetchVerdict(input, abort.signal, fetchDecision, rememberObservationGrant);
        if (expired()) return timeout;
        if (!await isProtected(hostname)) return hold;
        const current = await getDecisionServer();
        if (current?.revision !== server.revision || current?.port !== port) return hold;
        return expired() ? timeout : verdict;
      }
      try {
        return await Promise.race([inspectDraft(), deadline]);
      } finally {
        clearTimeout(timer);
        abort.abort();
      }
    }
    inspect().then(reply, () => reply(hold));
    return true;
  };
}
