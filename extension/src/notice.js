chrome.runtime.onMessage.addListener((message, sender) => {
  if (location.origin !== 'http://n2sf-demo.test:18000' || sender.id !== chrome.runtime.id ||
      message?.type !== 'inspection') return;
  const {action, summary} = message.observation ?? {};
  if (!['BLOCK','HOLD','MASK'].includes(action) || typeof summary !== 'string') return;
  const host = document.createElement('aside');
  const root = host.attachShadow({mode:'closed'});
  const box = document.createElement('div');
  box.setAttribute('role','status');
  box.style.cssText = 'position:fixed;right:1rem;bottom:1rem;z-index:2147483647;max-width:80vw;padding:.85rem 1rem;background:#182f34;color:white;border-radius:.5rem;font:14px/1.6 system-ui';
  box.textContent = 'N2SF · ' + summary;
  const dismiss = document.createElement('button');
  dismiss.type = 'button';
  dismiss.textContent = '닫기';
  dismiss.style.cssText = 'margin-left:1rem;color:inherit;background:transparent;border:1px solid #91aaa8;border-radius:.25rem;cursor:pointer';
  dismiss.addEventListener('click', () => host.remove());
  box.append(dismiss);
  root.append(box);
  document.documentElement.append(host);
  setTimeout(() => host.remove(), 8000);
});
