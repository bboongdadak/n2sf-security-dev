// The browser-mode dashboard exposes only incident metadata.
const reasons = {
  // Older stored incidents may name a specific extension. New losses share one reason.
  extension_removed: '검사 확장이 삭제되었습니다.',
  extension_disabled: '검사 확장이 사용 중지되었습니다.',
  proxy_route_unverified: '시연용 프록시 경로를 확인할 수 없습니다.',
  extension_signal_lost: '검사 확장의 상태 신호가 끊겼습니다. 확장과 Windows 연결을 확인하세요.',
  watcher_signal_lost: '감시 확장의 상태 신호가 끊겼습니다.',
  monitoring_lost: '두 확장의 상태 신호가 끊겼습니다.',
  protection_not_ready: '검사 확장의 첫 연결을 확인할 수 없습니다.'
};
const banner = document.createElement('aside');
banner.setAttribute('role','alert');
banner.setAttribute('aria-atomic','true');
banner.style.cssText = 'position:sticky;top:0;z-index:2147483647;background:#841d27;color:white;padding:12px 18px;font:600 15px/1.5 system-ui;text-align:center';
banner.hidden = true;
document.body.prepend(banner);
let sound, incident, announced, online = false;
function chime() {
  if (!incident || announced === incident || sound?.state !== 'running') return;
  announced = incident;
  const tone = sound.createOscillator(), volume = sound.createGain();
  tone.connect(volume);
  volume.connect(sound.destination);
  tone.frequency.value = 680;
  volume.gain.value = 0.08;
  volume.gain.exponentialRampToValueAtTime(0.001, sound.currentTime + 0.4);
  tone.start();
  tone.stop(sound.currentTime + 0.4);
}
async function enableSound() {
  if (!window.AudioContext) return;
  try {
    sound ??= new AudioContext();
    if (sound.state !== 'running') await sound.resume();
    chime();
  } catch { /* A visual alert remains available if audio is disallowed. */ }
}
for (const event of ['pointerdown','keydown']) {
  window.addEventListener(event, enableSound, {passive:true});
}
function render(text) {
  if (text !== banner.textContent) banner.textContent = text;
  banner.hidden = !text;
}
async function refresh() {
  try {
    const response = await fetch('/api/protection/alerts', {
      cache:'no-store', credentials:'omit', redirect:'error', signal:AbortSignal.timeout(3000)
    });
    if (response.status === 404 && !online) return; // Shared dashboard outside Browser Mode.
    if (!response.ok) throw Error('alerts_unavailable');
    const {active} = await response.json();
    online = true;
    if (active === null) {
      incident = null;
      render('');
    } else {
      incident = active.session_id + '/' + active.id;
      const time = new Date(active.detected_at).toLocaleString('ko-KR');
      render('[긴급] ' + (reasons[active.reason_code] || '보호 상태 확인 실패') +
        ' 시연용 ChatGPT 연결 차단  |  ' + time);
      chime();
    }
  } catch {
    render('경보 서버와 연결할 수 없습니다. 현재 보호 상태를 확인하세요.');
  }
  setTimeout(refresh, 1000);
}
refresh();
