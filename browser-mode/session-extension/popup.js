const byId = id => document.getElementById(id);
const state = byId('state'), detail = byId('detail'), timer = byId('time');
const password = byId('password'), toggle = byId('toggle');
const feedback = byId('feedback');
let mode = 'blocked', busy = false, checking = null;
const errors = {
  wrong_password:'확장 프로그램 전용 비밀번호가 일치하지 않습니다.',
  setup_required:'확장 프로그램 전용 비밀번호를 먼저 등록하세요.',
  rate_limited:'입력 횟수를 초과했습니다. 60초 후 다시 시도하세요.',
  state_changed:'상태가 바뀌었습니다. 현재 상태를 확인하세요.',
  admin_unavailable:'확장 프로그램 비밀번호 설정을 확인할 수 없습니다.',
  busy:'다른 전환 요청을 처리하고 있습니다.',
  link_lost:'전환을 확인할 수 없습니다. 보호 연결을 확인하세요.'
};
function buttons() {
  password.disabled = busy || mode === 'blocked';
  toggle.disabled = password.disabled || !password.value;
}
function render(status) {
  const seconds = status?.pauseSeconds;
  const paused = status?.active === false && Number.isInteger(seconds) && seconds > 0 && seconds <= 180;
  const next = paused ? 'off' : status?.active === true ? 'on' : 'blocked';
  if (mode !== next) {
    password.value = '';
    if (feedback.dataset.error !== 'true') feedback.textContent = '';
  }
  mode = document.body.dataset.mode = next;
  byId('manager').hidden = mode === 'blocked';
  timer.hidden = !paused;
  timer.textContent = paused ? Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0') : '';
  toggle.textContent = paused ? '검사 다시 시작' : '검사 3분 중지';
  state.textContent = paused ? '검사 일시 중지' : mode === 'on' ? '보호 중' : 'ChatGPT 연결 차단';
  detail.textContent = paused ? '자동 복구 전에는 정보를 보내지 마세요.'
    : mode === 'blocked' ? '보안 프로그램 연결을 확인하세요.'
    : status.chatGuard === 'missing' ? '입력 검사를 위해 페이지를 새로고침하세요.'
    : '질문과 첨부 내용을 검사하고 기록합니다.';
  buttons();
}
async function statusCheck() {
  if (checking || busy) return;
  const poll = checking = Symbol();
  try {
    const status = await chrome.runtime.sendMessage({command:'status'});
    if (checking === poll) render(status);
  } catch {
    if (checking === poll) render(null);
  } finally {
    if (checking === poll) checking = null;
  }
}
byId('manager').onsubmit = async event => {
  event.preventDefault();
  if (busy || mode === 'blocked' || !password.value) return;
  busy = true;
  // Ignore an earlier poll even if it finishes after the administrator command.
  checking = null;
  buttons();
  feedback.dataset.error = 'false';
  feedback.textContent = '관리자 권한을 확인하고 있습니다.';
  const action = mode === 'off' ? 'enable' : 'disable';
  let result = 'link_lost';
  try {
    const response = chrome.runtime.sendMessage({command:'admin-change', action, password:password.value});
    password.value = '';
    const status = await response;
    result = status?.result;
    render(typeof status?.active === 'boolean' ? status : await chrome.runtime.sendMessage({command:'status'}));
  } catch {
    result = 'link_lost';
    render(null);
  } finally {
    password.value = '';
    busy = false;
    buttons();
  }
  const changed = result === 'ok' && mode === (action === 'enable' ? 'on' : 'off');
  feedback.dataset.error = String(!changed);
  feedback.textContent = changed ? (mode === 'on' ? '보호를 다시 켰습니다.' : '검사를 3분간 중지했습니다.')
    : errors[result] || errors.link_lost;
};
password.oninput = buttons;
statusCheck();
setInterval(statusCheck, 1000);
