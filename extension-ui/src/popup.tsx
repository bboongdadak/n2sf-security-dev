import { createRoot } from 'react-dom/client';
import { descriptions, proxyLabels, useProtection } from './useProtection';
import './popup.css';

function ProtectionPopup() {
  const { kind, health, busy, confirmed, setConfirmed, updateRoute, checkProxy } = useProtection();
  const active = kind === 'active';
  const needsReset = kind === 'changed' || kind === 'migration_failed';
  const unknown = kind === 'loading' || kind === 'error' || needsReset;
  const canToggle = active || kind === 'direct' || (kind === 'system' && confirmed);

  return <main className="px-[20px] py-[18px]">
    <div className="flex items-center justify-between gap-[16px]">
      <div>
        <span className="text-[12px] font-bold tracking-[.06em] text-brand">N2SF</span>{' '}
        <span id="extension-version" className="ml-[4px] text-[12px] text-muted">v{chrome.runtime.getManifest().version}</span>
        <h1 id="protection-label" className="mt-[2px] text-[18px] font-bold">정보흐름 보호</h1>
      </div>
      <button type="button" id="toggle" role="switch" aria-labelledby="protection-label"
        aria-checked={active} data-state={unknown ? 'unknown' : active ? 'on' : 'off'} disabled={busy || !canToggle}
        onClick={() => void updateRoute({ type: active ? 'disable' : 'enable', systemDirectConfirmed: confirmed })}
        className="relative h-[40px] w-[82px] flex-none rounded-full bg-pending px-[10px] text-right text-[13px] font-[750] text-white data-[state=off]:bg-off data-[state=on]:bg-on data-[state=on]:text-left">
        <span aria-hidden="true" className={'absolute left-[5px] top-[5px] h-[30px] w-[30px] rounded-full bg-white transition-transform duration-150 motion-reduce:transition-none' + (active ? ' translate-x-[42px]' : '')} />
        <span id="toggle-text" aria-hidden="true">{kind === 'loading' ? '…' : unknown ? '?' : active ? 'ON' : 'OFF'}</span>
      </button>
    </div>
    <p id="decision-hint" className="mt-[12px] text-[12px] text-muted">
      보호를 켜면 ChatGPT·Claude·Gemini의 연결이 팀 프록시를 거칩니다. HTTPS 검사에는 이 환경에서 승인한 프록시 인증서가 필요합니다.
    </p>
    <p id="state-description" role="status" hidden={!descriptions[kind]} className="mt-[14px] text-muted">{descriptions[kind]}</p>
    <label id="system-check" hidden={kind !== 'system'} className="mt-[14px] flex items-baseline gap-[7px] text-[13px] text-muted">
      <input type="checkbox" id="system-direct" checked={confirmed} onChange={event => setConfirmed(event.currentTarget.checked)} className="accent-on" />
      이 Chrome 환경에서 별도 시스템 프록시를 사용하지 않음을 확인했습니다.
    </label>
    <button type="button" id="recover" hidden={!(needsReset || kind === 'error')} disabled={busy}
      onClick={() => void updateRoute({ type: needsReset ? 'disable' : 'status' })}
      className="mt-[10px] rounded-[6px] border border-[#aebcb3] bg-white px-[10px] py-[4px]">
      {needsReset ? '기존 설정 해제' : '다시 확인'}
    </button>
    <section aria-labelledby="proxy-heading" className="mt-[14px] border-t border-[#e0e7e3] pt-[12px]">
      <div className="flex items-center justify-between">
        <h2 id="proxy-heading" className="text-[14px] font-bold">팀 프록시</h2>
        <button type="button" id="check-proxy" disabled={!active || health === 'checking' || busy}
          onClick={() => void checkProxy()}
          className="rounded-[8px] border border-[#bdc9c1] bg-white px-[8px] py-[3px] text-[12px]">
          다시 확인
        </button>
      </div>
      <p id="proxy-status" role="status" data-state={health} className="my-[4px] font-semibold data-[state=connected]:text-on data-[state=unreachable]:text-[#9b452c]">{proxyLabels[health]}</p>
      <small className="text-muted">127.0.0.1:18081</small>
    </section>
  </main>;
}

createRoot(document.getElementById('root')!).render(<ProtectionPopup />);
