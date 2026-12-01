// Loaded only in the disposable copy of the popup.
import {DASHBOARD_URL, DEMO_URL} from './routing.mjs';

const waitFor = async (check, timeout = 8000) => {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('Timed out waiting for the current stage');
};
const rpc = async () => (await chrome.runtime.sendMessage({type:'status'})).state;
// This permission is added only to the disposable test copy. The tab is the local fixture
// created by this popup. Dispatch browser input so isTrusted and user activation are real.
async function exerciseGestures(tab, host) {
  const debug = {tabId:tab.id};
  const fixtureUrl = 'https://' + host + '/fixture';
  const handled = new Set();
  const command = (method, args) => chrome.debugger.sendCommand(debug, method, args);
  await chrome.debugger.attach(debug, '1.3');
  try {
    await waitFor(async () => {
      const page = await chrome.tabs.get(tab.id);
      if (page.url !== fixtureUrl && page.url !== fixtureUrl + '/another-chat') {
        throw new Error('unexpected test origin');
      }
      if (page.title?.startsWith('provider-failed-')) {
        stage += '-' + page.title;
        throw new Error('provider checks failed');
      }
      if (page.title === 'provider-protected') return true;
      const marker = /^gesture-(\d+)-(click|enter|submit)-(\d+)-(\d+)$/.exec(page.title);
      if (!marker || handled.has(marker[1])) return false;
      handled.add(marker[1]);
      if (marker[2] === 'enter') {
        const key = {key:'Enter', code:'Enter', windowsVirtualKeyCode:13};
        await command('Input.dispatchKeyEvent', {...key, type:'rawKeyDown'});
        await command('Input.dispatchKeyEvent', {...key, type:'keyUp'});
      } else {
        const point = {x:Number(marker[3]), y:Number(marker[4]), button:'left', clickCount:1};
        await command('Input.dispatchMouseEvent', {...point, type:'mousePressed', buttons:1});
        await command('Input.dispatchMouseEvent', {...point, type:'mouseReleased', buttons:0});
      }
      await command('Runtime.evaluate', {
        expression:"window.dispatchEvent(new Event('n2sf-fixture-gesture-finished'))",
      });
      return false;
    }, 55000);
  } finally {
    await chrome.debugger.detach(debug);
  }
}
const toggle = document.querySelector('#toggle');
const switchReady = state => toggle.dataset.state === state &&
  toggle.getAttribute('aria-checked') === String(state === 'on') &&
  toggle.textContent.trim() === state.toUpperCase();
let stage = 'initial';
try {
  await fetch('COLLECTOR/started', {method:'POST', signal:AbortSignal.timeout(3000)});
  await waitFor(() => switchReady('off'));
  if (getComputedStyle(toggle).backgroundColor !== 'rgb(173, 52, 52)') throw new Error('OFF color');
  const initial = await rpc();
  if (initial.kind === 'system') document.querySelector('#system-direct').click();
  stage = 'enable';
  toggle.click();
  await waitFor(() => switchReady('on'));
  if (getComputedStyle(toggle).backgroundColor !== 'rgb(22, 112, 71)') throw new Error('ON color');
  if (document.querySelector('#providers, #apply, #last-notice, #audit-status, #demo, #dashboard, #decision-mode') ||
      [...document.links].some(link => [DEMO_URL, DASHBOARD_URL].includes(link.href))) {
    throw new Error('Unexpected demo log or navigation in the user popup');
  }
  const providers = ['chatgpt.com','claude.ai','gemini.google.com'];
  let firstTab;
  for (const host of providers) {
    // Existing 0.4.0 installs may still carry either retired preference.
    if (host === 'claude.ai') await chrome.storage.local.set({decisionMode:'demo'});
    if (host === 'gemini.google.com') await chrome.storage.local.set({decisionMode:'server'});
    stage = 'provider-' + host;
    const tab = await chrome.tabs.create({url:'https://' + host + '/fixture', active:true});
    firstTab ??= tab;
    await waitFor(async () => (await chrome.tabs.get(tab.id)).url === 'https://' + host + '/fixture');
    await exerciseGestures(tab, host);
  }
  stage = 'demo';
  // Earlier observations were queued before the dashboard was linked.
  const auditTab = await chrome.tabs.create({url:'AUDITURL/', active:false});
  stage = 'browser-audit';
  await waitFor(async () => {
    const local = await chrome.storage.local.get(null);
    return (await chrome.storage.session.get('observerToken')).observerToken &&
      !Object.keys(local).some(key => key.startsWith('audit-pending:'));
  });
  stage = 'dashboard-screen';
  const dashboardTarget = {tabId:auditTab.id};
  await chrome.debugger.attach(dashboardTarget, '1.3');
  try {
    const dashboardJs = async expression => (await chrome.debugger.sendCommand(
      dashboardTarget, 'Runtime.evaluate', {expression, returnByValue:true},
    )).result.value;
    await waitFor(() => dashboardJs("!!document.querySelector('nav .nav-item')"));
    await dashboardJs("[...document.querySelectorAll('nav .nav-item')].find(b => b.textContent.includes('요청 기록')).click()");
    // Open the edited ChatGPT gesture by its visible browser outcome.
    await waitFor(() => dashboardJs("!!document.querySelector('input[type=search]')"));
    await dashboardJs(`(() => {
      const field = document.querySelector('input[type=search]');
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, 'chatgpt.com');
      field.dispatchEvent(new Event('input', {bubbles:true}));
    })()`);
    const editedRow = "[...document.querySelectorAll('.requests-table tbody tr')].find(row => " +
      "row.innerText.includes('chatgpt.com') && row.innerText.includes('초안 변경으로 전송 중단'))";
    await waitFor(() => dashboardJs(`Boolean(${editedRow})`));
    await dashboardJs(`${editedRow}.querySelector('.request-link').click()`);
    await waitFor(() => dashboardJs(`(() => {
      const stages = document.querySelectorAll('dialog .decision-stage');
      return stages.length === 2 && stages[0].querySelector('h3').innerText === '서버 판정' &&
        stages[0].querySelector('.badge')?.innerText === '마스킹' &&
        stages[0].innerText.includes('fixture_masked') &&
        stages[1].querySelector('h3').innerText === '크롬 확장 처리' &&
        stages[1].querySelectorAll('.browser-observation').length === 1 &&
        stages[1].querySelector('.badge')?.innerText === '보류' &&
        stages[1].innerText.includes('초안 변경으로 전송 중단');
    })()`));
  } finally {
    await chrome.debugger.detach(dashboardTarget);
  }
  const demo = await chrome.tabs.create({url:DEMO_URL, active:false});
  await waitFor(async () => (await chrome.tabs.get(demo.id)).title === 'n2sf-qa-complete');
  stage = 'disable';
  toggle.click();
  await waitFor(() => switchReady('off'));
  if ((await rpc()).kind !== initial.kind) throw new Error('Original proxy setting not restored');
  stage = 'release';
  await chrome.tabs.update(firstTab.id, {url:'https://chatgpt.com/fixture#off'});
  await waitFor(async () => (await chrome.tabs.get(firstTab.id)).title === 'provider-released');
  stage = 'passed';
} finally {
  await fetch('COLLECTOR/result/' + stage, {method:'POST'});
}
