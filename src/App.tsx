import { useEffect, useState } from 'react';
import { useDebounced, useResource } from './api';
import { actions, actionKey, analysisLabels, browserReasons, dateTime, number, outcomeKey, outcomes, shortId } from './format';
import { Icon } from './icons';
import type { IconName } from './icons';
import type { Action, Health, Outcome, Overview, RequestPage, RequestRow } from './types';
import { DetailDialog } from './DetailDialog';

type Page = 'overview' | 'requests' | 'system';
const navigation: Array<{ page: Page; label: string; icon: IconName }> = [
  { page: 'overview', label: '전체 현황', icon: 'grid' },
  { page: 'requests', label: '요청 기록', icon: 'list' },
  { page: 'system', label: '연결 상태', icon: 'activity' },
];

export function Badge({ action, outcome }: { action?: string | null; outcome?: string | null }) {
  const item = outcome !== undefined ? outcomes[outcomeKey(outcome)] : actions[actionKey(action)];
  return <span className={`badge ${item.tone}`}><span className="badge-mark" />{item.label}</span>;
}

export function ErrorPanel({ message, retry }: { message: string; retry?: () => void }) {
  return <div className="error-panel" role="alert"><Icon name="alert" /><div><strong>연결을 확인해 주세요</strong><p>{message}</p></div>{retry && <button className="button small" onClick={retry}>다시 시도</button>}</div>;
}

function Empty({ title = '아직 기록이 없습니다', description = '분석과 전송 결과가 도착하면 이곳에 표시됩니다.' }: { title?: string; description?: string }) {
  return <div className="empty-state"><div className="empty-icon"><Icon name="layers" size={26} /></div><strong>{title}</strong><p>{description}</p></div>;
}

function RequestTable({ rows, open, compact = false, loading }: { rows: RequestRow[]; open: (id: string) => void; compact?: boolean; loading?: boolean }) {
  return <div className="table-scroll"><table className="requests-table" aria-label={compact ? '최근 요청 기록' : '요청 기록'} aria-busy={loading}>
    <thead><tr><th>요청 / 사용자</th><th>목적지</th>{!compact && <th>분석</th>}<th>정책 판정</th><th>전송 결과</th><th>요청 시각 <span className="sort-indicator">↓</span></th><th><span className="sr-only">상세</span></th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.request_id}>
      <td><button className="request-link" onClick={() => open(row.request_id)} aria-label={`요청 ${shortId(row.request_id)} 상세 보기`}><span className="request-glyph"><Icon name="file" size={17} /></span><span><strong className="mono">{shortId(row.request_id)}</strong><small>{row.source === 'chrome_extension' ? '크롬 확장' : row.principal_id || '사용자 미확인'}</small></span></button></td>
      <td><span className="destination" title={row.destination_id || undefined}>{row.destination_id || '미확인'}</span></td>
      {!compact && <td><span className={`analysis-label ${row.analysis_status === 'failed' ? 'text-red' : row.analysis_status === 'partial' ? 'text-amber' : ''}`}>{row.source === 'chrome_extension' ? browserReasons[row.reason_code || ''] : analysisLabels[row.analysis_status || ''] || '미수신'}</span></td>}
      <td><Badge action={row.action} /></td><td><span className={`outcome-label ${outcomeKey(row.transmission_status) === 'UPSTREAM_UNCONFIRMED' ? 'text-amber' : ''}`}>{outcomes[outcomeKey(row.transmission_status)].label}</span></td>
      <td className="time-cell">{dateTime(row.created_at, true)}</td>
      <td><button className="icon-button table-open" onClick={() => open(row.request_id)} aria-label={`요청 ${shortId(row.request_id)} 열기`}><Icon name="chevron" size={16} /></button></td>
    </tr>)}</tbody>
  </table></div>;
}

function DecisionChart({ data, select }: { data: Overview; select: (action: Action) => void }) {
  const order: Action[] = ['ALLOW', 'MASK', 'BLOCK', 'HOLD', 'PENDING'];
  const total = order.reduce((sum, action) => sum + (data.decisions[action] || 0), 0);
  let offset = 0;
  const radius = 57;
  const circumference = 2 * Math.PI * radius;
  return <section className="panel decision-panel"><div className="panel-heading"><div><h2>정책 판정 분포</h2><p>저장된 요청의 최신 판정 기준</p></div><Icon name="shield" size={20} /></div>
    <div className="decision-layout"><div className="donut-wrap"><svg viewBox="0 0 152 152" role="img" aria-label={`정책 판정 총 ${number(total)}건`}><circle cx="76" cy="76" r={radius} fill="none" stroke="#edf1ef" strokeWidth="18" />{order.map(action => {
      const value = data.decisions[action] || 0;
      const length = total ? value / total * circumference : 0;
      const segmentOffset = offset;
      offset += length;
      return <circle key={action} cx="76" cy="76" r={radius} fill="none" stroke={actions[action].color} strokeWidth="18" strokeDasharray={`${Math.max(0, length - (value && total > value ? 3 : 0))} ${circumference}`} strokeDashoffset={-segmentOffset} transform="rotate(-90 76 76)" />;
    })}<text x="76" y="76" textAnchor="middle" className="donut-number">{number(total)}</text><text x="76" y="96" textAnchor="middle" className="donut-caption">전체 요청</text></svg></div>
      <div className="legend">{order.map(action => <button key={action} className="legend-row" onClick={() => select(action)}><span className={`legend-swatch ${actions[action].tone}`} /><span>{actions[action].label}</span><strong>{number(data.decisions[action])}</strong><small>{total ? Math.round((data.decisions[action] || 0) / total * 100) : 0}%</small></button>)}</div>
    </div>
  </section>;
}

function TransmissionPanel({ data, select }: { data: Overview; select: (outcome: Outcome) => void }) {
  const order: Outcome[] = ['UPSTREAM_RESPONDED', 'NOT_FORWARDED', 'UPSTREAM_UNCONFIRMED', 'PENDING'];
  if (data.transmissions.BROWSER_ONLY) order.push('BROWSER_ONLY');
  const max = Math.max(1, ...order.map(key => data.transmissions[key] || 0));
  return <section className="panel transmission-panel"><div className="panel-heading"><div><h2>실제 전송 관측</h2><p>정책 판정과 전송 결과를 구분합니다</p></div><Icon name="activity" size={20} /></div>
    <div className="transmission-bars">{order.map(key => <button className="transmission-row" key={key} onClick={() => select(key)}><span>{outcomes[key].label}</span><svg viewBox="0 0 180 8" preserveAspectRatio="none" aria-hidden="true"><rect width="180" height="8" rx="4" fill="#edf1ef" /><rect width={(data.transmissions[key] || 0) / max * 180} height="8" rx="4" fill={key === 'UPSTREAM_RESPONDED' ? '#16856c' : key === 'UPSTREAM_UNCONFIRMED' ? '#c79a4c' : '#a7b5b8'} /></svg><strong>{number(data.transmissions[key])}<small>건</small></strong></button>)}</div>
    <div className="panel-note"><Icon name="clock" size={16} /><span>응답 관측은 외부 서비스의 저장·학습 여부를 의미하지 않습니다.</span></div>
  </section>;
}

export function App() {
  const [page, setPage] = useState<Page>('overview');
  const [revision, setRevision] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const [offset, setOffset] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const query = useDebounced(search);
  const overview = useResource<Overview>('/api/overview', revision);
  const health = useResource<Health>('/health', revision);
  const params = new URLSearchParams({ limit: page === 'overview' ? '6' : '15', offset: String(page === 'overview' ? 0 : offset) });
  if (page === 'requests') { if (query) params.set('q', query); if (action) params.set('action', action); if (outcome) params.set('outcome', outcome); }
  const requests = useResource<RequestPage>(page === 'system' ? null : `/api/requests?${params}`, revision);
  const refresh = () => setRevision(value => value + 1);
  useEffect(() => {
    const changed = () => setRevision(value => value + 1);
    document.addEventListener('n2sf-audit-committed', changed);
    return () => document.removeEventListener('n2sf-audit-committed', changed);
  }, []);
  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => { if (document.visibilityState === 'visible' && !selected) setRevision(value => value + 1); }, 10000);
    return () => clearInterval(timer);
  }, [autoRefresh, selected]);
  useEffect(() => { setOffset(0); }, [query, action, outcome]);
  const showRequests = (nextAction = '', nextOutcome = '') => { setAction(nextAction); setOutcome(nextOutcome); setSearch(''); setOffset(0); setPage('requests'); };
  const busy = overview.loading || health.loading || requests.loading;
  const apiConnected = !!health.data && !health.error;
  const demo = overview.data?.demo ?? health.data?.demo ?? false;
  const total = overview.data?.total_requests;
  const percent = total ? Math.round(((overview.data?.decisions.BLOCK || 0) + (overview.data?.decisions.MASK || 0)) / total * 100) : 0;
  const now = new Intl.DateTimeFormat('ko-KR', { timeZone: 'Asia/Seoul', year: 'numeric', month: 'long', day: 'numeric', weekday: 'short' }).format(new Date());

  return <div className="app-shell">
    <aside className="sidebar"><a className="brand" href="#" onClick={event => { event.preventDefault(); setPage('overview'); }} aria-label="N2SF 전체 현황"><span className="brand-symbol"><Icon name="shield" size={27} /></span><span><strong>N2SF</strong><small>정보흐름 관제</small></span></a>
      <div className="workspace-label">관리자 워크스페이스</div>
      <nav aria-label="주 메뉴">{navigation.map(item => <button key={item.page} className={`nav-item ${page === item.page ? 'selected' : ''}`} aria-current={page === item.page ? 'page' : undefined} onClick={() => setPage(item.page)}><Icon name={item.icon} /><span>{item.label}</span>{item.page === 'requests' && total !== undefined && <small>{number(total)}</small>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="sidebar-context"><Icon name="layers" size={18} /><div><strong>LLM 보안 프로젝트</strong><small>N2SF 기반 정보흐름 통제</small></div></div><div className="sidebar-user"><span className="avatar">관</span><span><strong>관리자 콘솔</strong><small>로컬 개발 환경</small></span></div></div>
    </aside>
    <div className="workspace"><header className="topbar"><div className="breadcrumb">관리자 콘솔 <Icon name="chevron" size={14} /><strong>{navigation.find(item => item.page === page)?.label}</strong></div><div className="topbar-status">{demo && <span className="demo-chip">합성 데이터</span>}<span className={`connection-chip ${apiConnected ? 'online' : 'offline'}`}><span />{apiConnected ? 'API 연결됨' : health.loading ? '연결 확인 중' : 'API 연결 안 됨'}</span></div></header>
      <main id="main-content"><div className="page-heading"><div><div className="eyebrow">INFORMATION FLOW MONITOR</div><h1>{page === 'overview' ? '정보흐름 현황' : page === 'requests' ? '요청 기록' : '연결 상태'}</h1><p>{page === 'overview' ? '분석, 정책 판정, 실제 전송을 하나의 기록으로 확인하세요.' : page === 'requests' ? '각 요청이 어떤 판단을 거쳐 전송되었는지 확인하세요.' : '관리자 API와 데이터 저장소의 현재 상태를 확인하세요.'}</p></div><div className="heading-tools"><span className="current-date">{now}</span><button className="button refresh-button" onClick={refresh} disabled={busy}><Icon name="refresh" size={17} className={busy ? 'spinning' : ''} />새로고침</button></div></div>
        {page === 'overview' && <>
          {overview.error && <ErrorPanel message={overview.error} retry={refresh} />}
          <div className="metrics" aria-busy={overview.loading}>
            <button className="metric primary-metric" onClick={() => showRequests()}><div className="metric-label">전체 요청<Icon name="layers" /></div><div className="metric-value">{total === undefined ? '—' : number(total)}<small>건</small></div><div className="metric-note">저장된 전체 요청 기록</div></button>
            <button className="metric" onClick={() => showRequests('BLOCK')}><div className="metric-label">차단된 요청<Icon name="shield" /></div><div className="metric-value">{overview.data ? number(overview.data.decisions.BLOCK) : '—'}<small>건</small></div><div className="metric-note"><span className="mini-line red" />정책에 따라 전송 제한</div></button>
            <button className="metric" onClick={() => showRequests('MASK')}><div className="metric-label">마스킹 판정<Icon name="sliders" /></div><div className="metric-value">{overview.data ? number(overview.data.decisions.MASK) : '—'}<small>건</small></div><div className="metric-note"><span className="mini-line blue" />전송 내용 변경 요청</div></button>
            <button className="metric" onClick={() => showRequests('', 'UPSTREAM_UNCONFIRMED')}><div className="metric-label">전송 불확실<Icon name="clock" /></div><div className="metric-value">{overview.data ? number(overview.data.transmissions.UPSTREAM_UNCONFIRMED) : '—'}<small>건</small></div><div className="metric-note"><span className="mini-line amber" />수신 여부 확인 필요</div></button>
          </div>
          <div className="overview-grid">{overview.data ? <><DecisionChart data={overview.data} select={next => showRequests(next)} /><TransmissionPanel data={overview.data} select={next => showRequests('', next)} /></> : <><div className="panel chart-placeholder"><span className="skeleton-line" /><span className="skeleton-circle" /></div><div className="panel chart-placeholder"><span className="skeleton-line" /><span className="skeleton-block" /></div></>}</div>
          <section className="panel recent-panel"><div className="panel-heading"><div><h2>최근 요청</h2><p>요청별 판정과 실제 전송 결과</p></div><button className="text-button" onClick={() => showRequests()}>전체 기록 보기</button></div>{requests.error ? <ErrorPanel message={requests.error} retry={refresh} /> : requests.data?.items.length ? <RequestTable rows={requests.data.items} open={setSelected} compact loading={requests.loading} /> : requests.loading ? <div className="table-loading" role="status">요청 기록을 불러오는 중입니다.</div> : <Empty />}</section>
          {overview.data && <div className="overview-footnote"><span>전체 요청 중 차단·마스킹 판정 <strong>{percent}%</strong></span><span>분석 공백 <strong>{number(overview.data.analysis_gaps)}건</strong></span><span>관측 기록 기준 · 한국 표준시</span></div>}
        </>}
        {page === 'requests' && <section className="panel records-panel"><div className="records-heading"><div><h2>전체 요청 <span className="count-chip">{requests.data ? number(requests.data.total) : '—'}</span></h2><p>기록을 선택하면 분석부터 전송까지 자세히 볼 수 있습니다.</p></div><label className="auto-refresh"><input type="checkbox" checked={autoRefresh} onChange={event => setAutoRefresh(event.target.checked)} /><span>10초마다 갱신</span></label></div>
          <div className="filters"><label className="search-box"><Icon name="search" size={18} /><span className="sr-only">요청 검색</span><input value={search} onChange={event => setSearch(event.target.value)} placeholder="요청 ID, 사용자, 목적지 검색" type="search" /></label><label className="select-wrap"><span className="sr-only">정책 판정 필터</span><select aria-label="정책 판정 필터" value={action} onChange={event => { setAction(event.target.value); setOffset(0); }}><option value="">모든 판정</option>{Object.entries(actions).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}</select><Icon name="chevron" size={14} /></label><label className="select-wrap"><span className="sr-only">전송 결과 필터</span><select aria-label="전송 결과 필터" value={outcome} onChange={event => { setOutcome(event.target.value); setOffset(0); }}><option value="">모든 전송 결과</option>{Object.entries(outcomes).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}</select><Icon name="chevron" size={14} /></label>{(search || action || outcome) && <button className="text-button clear-filter" onClick={() => { setSearch(''); setAction(''); setOutcome(''); setOffset(0); }}>초기화</button>}</div>
          {requests.error && <ErrorPanel message={requests.error} retry={refresh} />}
          {requests.data?.items.length ? <RequestTable rows={requests.data.items} open={setSelected} loading={requests.loading} /> : requests.loading ? <div className="table-loading" role="status">요청 기록을 불러오는 중입니다.</div> : <Empty title={search || action || outcome ? '조건에 맞는 기록이 없습니다' : undefined} description={search || action || outcome ? '검색어나 필터를 변경해 보세요.' : undefined} />}
          <div className="pagination"><span>{requests.data?.total ? `${number(offset + 1)}–${number(Math.min(offset + 15, requests.data.total))} / ${number(requests.data.total)}건` : '0건'}</span><div><button className="button small" disabled={offset === 0 || requests.loading} onClick={() => setOffset(value => Math.max(0, value - 15))}>이전</button><span className="page-number">{Math.floor(offset / 15) + 1}</span><button className="button small" disabled={!requests.data || offset + 15 >= requests.data.total || requests.loading} onClick={() => setOffset(value => value + 15)}>다음</button></div></div>
        </section>}
        {page === 'system' && <>
          {health.error && <ErrorPanel message={health.error} retry={refresh} />}
          <div className="system-grid"><section className="panel system-card"><div className="system-icon"><Icon name="activity" size={28} /></div><h2>관리자 API</h2><span className={`badge ${apiConnected ? 'green' : 'red'}`}>{apiConnected ? '연결됨' : '연결 확인 필요'}</span><p>요청·분석·판정·전송 결과를 조회합니다.</p><dl><dt>확인 주소</dt><dd className="mono">/health</dd><dt>마지막 확인</dt><dd>{health.updatedAt ? dateTime(health.updatedAt.toISOString(), true) : '미확인'}</dd></dl></section><section className="panel system-card"><div className="system-icon"><Icon name="database" size={28} /></div><h2>데이터 저장소</h2><span className={`badge ${apiConnected ? 'green' : 'neutral'}`}>{apiConnected ? (String(health.data?.database).toLowerCase().includes('postgres') ? 'PostgreSQL' : String(health.data?.database).toLowerCase().includes('sqlite') ? 'SQLite' : '연결됨') : '미확인'}</span><p>서버에 저장된 기록을 조회하며 브라우저에 원문을 별도로 저장하지 않습니다.</p><dl><dt>데이터 모드</dt><dd>{demo ? '기본 예시 및 수집 기록' : '저장된 이벤트'}</dd><dt>기록 갱신</dt><dd>새로고침 / 선택적 자동 갱신</dd></dl></section></div><section className="panel system-guide"><h2>상태를 읽는 방법</h2><div><Icon name="shield" /><p><strong>정책 판정</strong><span>엔진이 전송을 허용했는지, 내용을 변경하거나 중단하도록 했는지 나타냅니다.</span></p></div><div><Icon name="activity" /><p><strong>전송 관측</strong><span>프록시가 관측한 결과입니다. 허용 판정만으로 실제 전달을 확정하지 않습니다.</span></p></div><div><Icon name="clock" /><p><strong>전송 불확실</strong><span>응답이 끊겼더라도 외부 서버가 정보를 받았을 수 있습니다. 미전송과 구분해 확인합니다.</span></p></div></section>
        </>}
        <footer className="page-footer"><span>N2SF · 정보흐름 관제</span><span>{demo ? '합성 데이터로 구성된 개발 환경' : '분석 결과와 실제 전송 관측을 구분합니다'}<span className="footer-divider" />{overview.updatedAt ? `최근 갱신 ${dateTime(overview.updatedAt.toISOString())}` : '갱신 대기'}</span></footer>
      </main>
    </div>
    {selected && <DetailDialog requestId={selected} onClose={() => setSelected(null)} revision={revision} />}
  </div>;
}
