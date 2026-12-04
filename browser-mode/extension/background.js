importScripts('pac.js');
const NATIVE = 'com.n2sf.browser';
let busy = false;
function native(command) {
  return new Promise((resolve, reject) => {
    const port = chrome.runtime.connectNative(NATIVE);
    const timer = setTimeout(() => { port.disconnect(); reject(Error('Local host timeout')); }, 80000);
    port.onMessage.addListener(message => { clearTimeout(timer); resolve(message); port.disconnect(); });
    port.onDisconnect.addListener(() => { clearTimeout(timer); reject(Error(chrome.runtime.lastError?.message || 'Native host disconnected')); });
    port.postMessage({command});
  });
}
async function status() {
  const cfg = await current();
  let local;
  try { local = await native('status'); } catch { local = {ready:false, trusted:false}; }
  const active = cfg.levelOfControl === 'controlled_by_this_extension' && ownPAC(cfg.value);
  return {active, local, proxy:proxyEvidence(cfg), state:active ? (local.ready && local.trusted ? 'ON' : 'DEGRADED') : (cfg.levelOfControl === 'controlled_by_this_extension' ? 'DEGRADED' : 'OFF')};
}
async function enable() {
  const cfg = await current();
  if (cfg.levelOfControl === 'controlled_by_this_extension' && ownPAC(cfg.value)) return status();
  if (cfg.levelOfControl !== 'controllable_by_this_extension' || !['direct','system'].includes(cfg.value.mode)) throw Error('Existing proxy or managed policy: unchanged');
  const pre = await native('status');
  if (!pre.trusted || !pre.direct_baseline) throw Error('CA trust or isolated direct baseline not verified');
  const local = await native('start');
  if (!local.ready || !local.trusted || !local.direct_baseline || local.proxy_port !== PROXY_PORT || JSON.stringify(local.hosts) !== JSON.stringify(SUPPORTED_HOSTS)) throw Error('Local service is not ready');
  await applyPAC(makePAC(),cfg.value.mode);
  return status();
}
async function disable() {
  const cfg = await current();
  if (cfg.levelOfControl === 'controlled_by_this_extension') await chrome.proxy.settings.clear({scope:'regular_only'});
  try { await native('stop'); } catch { /* existing network setting already restored */ }
  return status();
}
chrome.runtime.onMessage.addListener((message,sender,reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL('popup.html')) return false;
  if (!['on','off','status'].includes(message?.command)) return false;
  if (busy) { reply({error:'Operation already running'}); return false; }
  busy = true;
  (async () => {
    try { reply(await ({on:enable,off:disable,status}[message.command])()); }
    catch(e) { reply({error:e.message}); }
    finally { busy=false; }
  })();
  return true;
});
// Never clear PAC automatically after a service failure: protected host fails closed.
