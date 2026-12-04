importScripts('pac.js');
const PAC = makePAC();
let busy = false;
async function dashboardAvailable() {
  try {
    const r = await fetch('http://127.0.0.1:28883/health', {
      method: 'GET', credentials: 'omit', cache: 'no-store', redirect: 'error',
      signal: AbortSignal.timeout(3000)
    });
    return r.ok && (await r.json()).status === 'ok';
  } catch { return false; }
}
async function status() {
  const cfg = await current();
  const proxy = proxyEvidence(cfg, PAC);
  const active = proxy.levelOfControl === 'controlled_by_this_extension' && proxy.pacMatches;
  const available = await dashboardAvailable();
  const off = proxy.levelOfControl === 'controllable_by_this_extension' && ['system','direct'].includes(proxy.mode);
  return { active, proxy, dashboardAvailable: available,
    state: active ? (available ? 'ON' : 'DEGRADED') : (off ? 'OFF' : 'CONFLICT') };
}
async function enable() {
  const cfg = await current();
  if (cfg.levelOfControl === 'controlled_by_this_extension' && ownPAC(cfg.value,PAC)) return status();
  if (cfg.levelOfControl !== 'controllable_by_this_extension' || !['direct','system'].includes(cfg.value.mode)) throw Error('Existing proxy or managed policy: unchanged');
  if (!await dashboardAvailable()) throw Error('N2SF dashboard unavailable. Start browser.sh demo first.');
  await applyPAC(PAC,cfg.value.mode);
  return status();
}
async function disable() {
  await clearOwnedPAC(PAC);
  return status();
}
chrome.runtime.onMessage.addListener((message,sender,reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html') || !['on','off','status'].includes(message?.command)) return false;
  if (busy) { reply({error:'Operation already running'}); return false; }
  busy = true;
  (async () => {
    try { const result=await ({on:enable,off:disable,status}[message.command])(); if(message.command!=='status')await announceGuardMode(); reply(result); }
    catch(e) { reply({error:e.message}); }
    finally { busy=false; }
  })();
  return true;
});
// Never auto-enable or clear PAC on startup, popup close, or health failure.
// OFF explicitly releases only our PAC; the WSL supervisor owns services and CA.

importScripts('guard_background.js');
