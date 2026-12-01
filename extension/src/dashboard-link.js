// Runs only in the isolated extension world on the local dashboard.
(() => {
  if (location.origin + location.pathname !== 'http://127.0.0.1:8765/' || window !== window.top) return;
  let linking = false;
  async function link() {
    if (linking) return;
    linking = true;
    try {
      const response = await fetch('/api/browser-link', {
        method:'POST', headers:{'X-N2SF-Extension':chrome.runtime.id},
        credentials:'omit', redirect:'error', cache:'no-store', signal:AbortSignal.timeout(4000),
      });
      if (!response.ok) return;
      const {token} = await response.json();
      await chrome.runtime.sendMessage({type:'audit-link', token});
    } catch {
      // A restarting dashboard can issue a fresh scoped grant when the tab regains focus.
    } finally {
      linking = false;
    }
  }
  void link();
  window.addEventListener('focus', link);
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id === chrome.runtime.id && message?.type === 'audit-committed') {
      document.dispatchEvent(new Event('n2sf-audit-committed'));
    }
    if (sender.id === chrome.runtime.id && message?.type === 'audit-relink') void link();
  });
})();
