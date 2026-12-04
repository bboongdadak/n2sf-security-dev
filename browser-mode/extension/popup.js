const state = document.getElementById('state');
const detail = document.getElementById('detail');
const buttons = [document.getElementById('on'),document.getElementById('off')];
async function run(command) {
  buttons.forEach(b=>b.disabled=true);
  state.textContent='확인 중';
  try {
    const r = await chrome.runtime.sendMessage({command});
    if (r.error) throw Error(r.error);
    state.textContent=r.state;
    detail.textContent=`Proxy mode: ${r.proxy.mode}\n제어권: ${r.proxy.levelOfControl}\nPAC 일치: ${r.proxy.pacMatches?'예':'아니오'} / mandatory: ${r.proxy.mandatory}\nCA 신뢰: ${r.local.trusted?'확인':'미확인'}\n로컬 서버: ${r.local.ready?'실행 중':'미준비'}\n결합 판정 제공자: ${r.local.combination_configured?'설정됨':'미설정 (승인 보류 가능)'}\n${r.state==='DEGRADED'?'대상 요청의 PAC 유지; 직접 연결로 자동 전환하지 않음.':''}`;
  } catch(e) {state.textContent='ERROR';detail.textContent=e.message;}
  finally { buttons.forEach(b=>b.disabled=false); }
}
buttons[0].onclick=()=>run('on');buttons[1].onclick=()=>run('off');run('status');
