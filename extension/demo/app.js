const examples = {
  public: '새빛 프로젝트의 공개 일정은 12월 20일입니다.',
  mask: '공유 코드 DEMO-1234',
  block: '훈련용 -----BEGIN PRIVATE KEY-----',
  hold: '미공개 협약을 검토 중입니다.',
};
const outcomes = {
  ALLOW: ['전송 허용', '공개 승인을 받은 문장입니다.'],
  MASK: ['마스킹 후 전송', '공유 코드를 가리고 바뀐 문장을 다시 검사했습니다.'],
  BLOCK: ['전송 차단', '보호 규칙에 해당하는 비밀키 표식이 있습니다.'],
  HOLD: ['전송 보류', '공개 여부를 결정할 수 없어 검토가 필요합니다.'],
};
const form = document.querySelector('#chat');
const promptInput = document.querySelector('#prompt');
const send = form.querySelector('[type=submit]');
promptInput.value = examples.public;
for (const button of form.querySelectorAll('[data-example]')) {
  button.addEventListener('click', () => {
    promptInput.value = examples[button.dataset.example];
    promptInput.focus();
  });
}
function render(title, reason, receipt, requestId) {
  document.querySelector('#result').hidden = false;
  document.querySelector('#status').textContent = title;
  document.querySelector('#reason').textContent = reason;
  document.querySelector('#receipt').textContent = receipt;
  document.querySelector('#request-id').textContent = requestId || '—';
}
form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (send.disabled || !promptInput.value.trim()) return;
  send.disabled = true;
  render('검사 중', '로컬 프록시의 판정을 기다리고 있습니다.', '확인 중');
  try {
    const response = await fetch('/chat', {
      method: 'POST', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({prompt: promptInput.value}), cache: 'no-store',
      redirect: 'error', signal: AbortSignal.timeout(10000),
    });
    const result = await response.json();
    const expected = {ALLOW:200, MASK:200, BLOCK:403, HOLD:422};
    if (response.status === expected[result.action]) {
      const [title, reason] = outcomes[result.action];
      const receipt = response.ok ? result.received_text : '전송되지 않았습니다.';
      render(title, reason, typeof receipt === 'string' ? receipt : '수신 내용 미확인', result.request_id);
    } else {
      render('처리 오류', result.reason_code || '프록시 오류', '수신 기록을 확인하세요.', result.request_id);
    }
  } catch {
    render('응답 미확인', '로컬 프록시 연결과 대시보드의 요청 기록을 확인하세요.', '확인할 수 없습니다.');
  } finally {
    send.disabled = false;
  }
});
