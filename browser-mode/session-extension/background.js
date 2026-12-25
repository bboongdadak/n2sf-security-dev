importScripts('protection.js', 'guard_background.js');

let token = null, expires = 0, pauseUntil = 0;
function protectionActive() {
  return !!token && Date.now() < expires;
}
function maintenanceActive() {
  return !token && Date.now() < expires && Date.now() < pauseUntil;
}
async function verifyRoute() {
  try {
    const response = await fetch('http://n2sf-guard.invalid/session', {
      credentials:'omit', cache:'no-store', redirect:'error', signal:AbortSignal.timeout(1800)
    });
    const session = response.ok && (await response.json()).session;
    if (/^[a-f0-9]{32}$/.test(session)) return {state:'ready', session};
  } catch { /* The probe is only reachable through the demo proxy. */ }
  return {state:'route_failed'};
}
function setProtection(result) {
  const previous = token ? 'ON' : pauseUntil ? 'OFF' : 'UNKNOWN';
  token = result?.active === true && /^[a-f0-9]{64}$/.test(result.token) ? result.token : null;
  const seconds = result?.active === false && Number.isInteger(result.pause_seconds)
    && result.pause_seconds > 0 && result.pause_seconds <= 180 ? result.pause_seconds : 0;
  pauseUntil = seconds ? Date.now() + 1000 * seconds : 0;
  expires = token || seconds ? Date.now() + 6000 : 0;
  const next = token ? 'ON' : seconds ? 'OFF' : 'UNKNOWN';
  if (previous !== next) {
    announceGuardMode();
    chrome.action?.setBadgeBackgroundColor({color:seconds ? '#A32525' : '#165F55'});
    chrome.action?.setBadgeText({text:seconds ? 'OFF' : token ? '' : '!'});
  }
}
async function activeChatReady() {
  try {
    const [tab]=await chrome.tabs.query({active:true,currentWindow:true,url:'https://chatgpt.com/*'});
    if(!tab)return 'no_chat';
    const response=await chrome.tabs.sendMessage(tab.id,{command:'guard-ready'},{frameId:0});
    return response?.ready===true?'ready':'missing';
  }catch{return 'missing';}
}
const changeMode = monitorSession(verifyRoute, setProtection);
function protectionStatus() {
  const pauseSeconds = maintenanceActive() ? Math.ceil((pauseUntil - Date.now()) / 1000) : 0;
  return {active:protectionActive(), pauseSeconds};
}
chrome.runtime.onMessage.addListener((message,sender,reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return false;
  if (message?.command === 'admin-change') {
    const {action, password} = message;
    if (!['enable','disable'].includes(action) || typeof password !== 'string' ||
        !password || Array.from(password).length > 256) return false;
    if (action === 'enable' ? !maintenanceActive() : !protectionActive()) {
      reply({result:'state_changed', ...protectionStatus()});
      return false;
    }
    changeMode(action, password).then(result => reply({result, ...protectionStatus()}));
    return true;
  }
  if (message?.command !== 'status') return false;
  (async () => {
    const chatGuard = protectionActive() ? await activeChatReady() : null;
    reply({...protectionStatus(), chatGuard});
  })();
  return true;
});
