importScripts('pac.js');
const LAB_PAC = makePAC(['n2sf-protected.test'], 28992);
let busy = false;
async function status() {
  const cfg = await current(), proxy = proxyEvidence(cfg, LAB_PAC);
  const active = proxy.levelOfControl === 'controlled_by_this_extension' && proxy.pacMatches;
  return {active,proxy,state:active?'ON':(proxy.levelOfControl==='controllable_by_this_extension' && ['system','direct'].includes(proxy.mode)?'OFF':'ERROR')};
}
chrome.runtime.onMessage.addListener((m,s,reply) => {
  if (s.id!==chrome.runtime.id || s.url!==chrome.runtime.getURL('popup.html') || !['on','off','status'].includes(m?.command)) return false;
  if (busy) {reply({error:'Operation already running'});return false;}
  busy=true;
  (async()=>{
    try {
      const cfg=await current();
      if(m.command==='on' && !(cfg.levelOfControl==='controlled_by_this_extension' && ownPAC(cfg.value,LAB_PAC))) await applyPAC(LAB_PAC,cfg.value.mode);
      if(m.command==='off') await clearOwnedPAC(LAB_PAC);
      reply(await status());
    } catch(e) {reply({error:e.message});} finally {busy=false;}
  })();return true;
});
