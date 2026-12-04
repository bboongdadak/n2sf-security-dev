const state = document.getElementById('state');
const detail = document.getElementById('detail');
const buttons = ['on','off','refresh'].map(id=>document.getElementById(id));
async function run(command) {
  buttons.forEach(b=>b.disabled=true);
  state.textContent='확인 중';
  try {
    const r = await chrome.runtime.sendMessage({command});
    if (r.error) throw Error(r.error);
    state.textContent=r.state;
    detail.textContent=`Proxy mode: ${r.proxy.mode}\n제어권: ${r.proxy.levelOfControl}\nPAC 일치: ${r.proxy.pacMatches} / mandatory: ${r.proxy.mandatory}\n대시보드 연결: ${r.dashboardAvailable?'정상':'실패'}\n${r.state==='DEGRADED'?'PAC 유지 중. 외부 직접 연결로 자동 전환하지 않습니다.':r.state==='OFF'?'N2SF 검사 없음. 로그인 후 ON으로 전환하세요.':''}`;
  } catch(e) {state.textContent='ERROR';detail.textContent=e.message;}
  finally { buttons.forEach(b=>b.disabled=false); }
}
buttons[0].onclick=()=>run('on');buttons[1].onclick=()=>run('off');buttons[2].onclick=()=>run('status');run('status');
