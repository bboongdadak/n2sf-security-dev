// Never clear PAC automatically after a service failure: protected host fails closed.
const SUPPORTED_HOSTS = ['chatgpt.com'];
const PROXY_PORT = 28881;
function makePAC(hosts = SUPPORTED_HOSTS, port = PROXY_PORT) {
  if (!Array.isArray(hosts) || !hosts.length || hosts.some(h => typeof h !== 'string' || !/^[a-z0-9.-]+$/.test(h)) || !Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid PAC target');
  const condition = hosts.map(h => `host === '${h}'`).join(' || ');
  return `function FindProxyForURL(url, host) {
    host = host.toLowerCase();
    if (${condition}) return 'PROXY 127.0.0.1:${port}';
    return 'DIRECT';
  }`;
}
function ownPAC(value, data = makePAC()) {
  return value?.mode === 'pac_script' && value.pacScript?.data === data && value.pacScript?.mandatory === true;
}
function proxyEvidence(cfg, data = makePAC()) {
  return {levelOfControl:cfg.levelOfControl, mode:cfg.value?.mode,
    mandatory:cfg.value?.pacScript?.mandatory === true,
    pacMatches:ownPAC(cfg.value, data)};
}
async function current() { return chrome.proxy.settings.get({incognito:false}); }
async function applyPAC(data, baselineMode) {
  const check = await current();
  if (check.levelOfControl !== 'controllable_by_this_extension' || check.value.mode !== baselineMode || !['direct','system'].includes(baselineMode)) throw Error('Proxy configuration changed or is managed');
  await chrome.proxy.settings.set({scope:'regular_only',value:{mode:'pac_script',pacScript:{data,mandatory:true}}});
  const applied = await current();
  if (applied.levelOfControl !== 'controlled_by_this_extension' || !ownPAC(applied.value,data)) {
    if (applied.levelOfControl === 'controlled_by_this_extension') await chrome.proxy.settings.clear({scope:'regular_only'});
    throw Error('PAC installation failed: '+JSON.stringify(proxyEvidence(applied,data)));
  }
  return applied;
}
async function clearOwnedPAC(data) {
  const cfg = await current();
  if (cfg.levelOfControl === 'controlled_by_this_extension' && ownPAC(cfg.value,data)) await chrome.proxy.settings.clear({scope:'regular_only'});
  return current();
}
if (typeof module !== 'undefined') module.exports = { makePAC, ownPAC, proxyEvidence, applyPAC, clearOwnedPAC, SUPPORTED_HOSTS, PROXY_PORT };
