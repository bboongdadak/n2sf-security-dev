// Exercise the demo's existing form and compare the receiver text shown to the user.
(async () => {
  const field = id => document.getElementById(id);
  const form = field('chat');
  const submit = form.querySelector('[type="submit"]');
  for (const [example, title, receipt] of [
    ['public', '전송 허용', '새빛 프로젝트의 공개 일정은 12월 20일입니다.'],
    ['mask', '마스킹 후 전송', '공유 코드 [마스킹됨]'],
    ['hold', '전송 보류', '전송되지 않았습니다.'],
    ['block', '전송 차단', '전송되지 않았습니다.'],
  ]) {
    form.querySelector('[data-example="' + example + '"]').click();
    form.requestSubmit();
    const deadline = Date.now() + 5000;
    while (submit.disabled && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    if (field('status').textContent !== title || field('receipt').textContent !== receipt ||
        !/^[0-9a-f-]{36}$/.test(field('request-id').textContent)) {
      throw new Error('Unexpected display for ' + example);
    }
  }
  if (!document.querySelector('aside')) throw new Error('Missing extension notification');
  document.title = 'n2sf-qa-complete';
})();
