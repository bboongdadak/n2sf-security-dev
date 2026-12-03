import { useEffect, useMemo, useState } from 'react';
import { LIVE_LOG_INTERVAL, useDebounced, useResource } from './api';
import { actions, actionKey, analysisLabels, browserReasons, dateTime, isQwenSource, number, outcomeKey, outcomes, qwenPolicyLabel, serviceName, shortId } from './format';
import { Icon } from './icons';
import type { IconName } from './icons';
import type { Action, Health, Outcome, Overview, RequestRow, SourceSpan } from './types';
import { DetailDialog } from './DetailDialog';
import { Button } from './components/ui/button';
import { Badge as StatusBadge } from './components/ui/badge';
import { ClientsPage, EvaluationPage, PolicyPage } from './ManagementPages';

type Page = 'overview' | 'requests' | 'classification' | 'risk' | 'events' | 'policy' | 'clients' | 'evaluation';
const navigation: Array<{ page: Page; label: string; icon: IconName }> = [
  { page: 'overview', label: '전체 현황', icon: 'grid' },
  { page: 'requests', label: '요청 기록', icon: 'list' },
  { page: 'classification', label: '보안등급 분류', icon: 'layers' },
  { page: 'risk', label: '정보결합 위험 탐색', icon: 'search' },
  { page: 'events', label: '보안 이벤트', icon: 'alert' },
  { page: 'policy', label: '정책 관리', icon: 'sliders' },
  { page: 'clients', label: '클라이언트 관리', icon: 'activity' },
  { page: 'evaluation', label: '성능 평가', icon: 'check' },
];

export function Badge({ action, outcome }: { action?: string | null; outcome?: string | null }) {
  const item = outcome !== undefined ? outcomes[outcomeKey(outcome)] : actions[actionKey(action)];
  return <StatusBadge variant={item.tone}><span aria-hidden="true" className="size-1 rounded-full bg-current" />{item.label}</StatusBadge>;
}

export function ErrorPanel({ message, retry }: { message: string; retry?: () => void }) {
  return <div className="error-panel" role="alert"><Icon name="alert" /><div><strong>연결을 확인해 주세요</strong><p>{message}</p></div>{retry && <Button variant="outline" size="sm" onClick={retry}>다시 시도</Button>}</div>;
}

function Empty({ title = '아직 기록이 없습니다', description = '분석과 전송 결과가 도착하면 이곳에 표시됩니다.' }: { title?: string; description?: string }) {
  return <div className="empty-state"><div className="empty-icon"><Icon name="layers" size={26} /></div><strong>{title}</strong><p>{description}</p></div>;
}

export function RequestTable({ rows, open, compact = false, loading, grades = false }: { rows: RequestRow[]; open: (id: string) => void; compact?: boolean; loading?: boolean; grades?: boolean }) {
  return <div className="table-scroll"><table className="requests-table" aria-label={compact ? '최근 요청 기록' : '요청 기록'} aria-busy={loading}>
    <thead><tr><th>요청 / 사용자</th><th>서비스 (도메인)</th>{!compact && <th>분석</th>}{grades && <><th>원문 등급</th><th>유효 등급</th></>}<th>서버 판정</th><th>확장 처리</th><th>전송 결과</th><th>요청 시각</th><th><span className="sr-only">상세</span></th></tr></thead>
    <tbody>{rows.map(row => {
      const browserOnly = row.source === 'chrome_extension';
      const browserReason = row.browser_reason ?? (browserOnly ? row.reason_code : null);
      const browserAction = row.browser_action ?? (browserOnly ? row.action : null);
      const destination = row.browser_provider ?? row.destination_id;
      const source = isQwenSource(row.source) ? qwenPolicyLabel(row.source, destination)
        : row.source === 'fixture' ? '예문 판정 서버' : row.source === 'difc' ? '팀 DIFC' : null;
      const analysisLabel = analysisLabels[row.analysis_status ?? '']
        ?? (isQwenSource(row.source) || (row.source === 'fixture' && destination === 'gemini.google.com') ? '상세에서 확인' : '미수신');
      return <tr key={row.request_id} data-request-id={row.request_id}
        onClick={event=>{if (!(event.target as Element).closest('button')) open(row.request_id);}}>
      <td data-label="요청 / 사용자"><button className="request-link" onClick={() => open(row.request_id)} aria-label={`요청 ${shortId(row.request_id)} 상세 보기`}>
        <span className="request-glyph"><Icon name="file" size={17} /></span>
        <span><strong className="mono">{shortId(row.request_id)}</strong><small>{browserOnly ? '크롬 확장' : [row.principal_id, source].filter(Boolean).join(' · ') || '사용자 미확인'}</small></span>
      </button></td>
    <td data-label="서비스 (도메인)"><strong>{serviceName(destination)}</strong><small className="domain-name">{destination || '미확인'}</small></td>
    {!compact && <td data-label="분석"><span className={`analysis-label ${row.combination_risk || row.analysis_status === 'failed' ? 'text-red' : row.analysis_status === 'partial' ? 'text-amber' : ''}`}>{row.combination_risk ? '정보결합 위험' : analysisLabel}</span></td>}
      {grades && <><td data-label="원문 등급">{row.original_grade ?? '미확인'}</td><td data-label="유효 등급">{row.effective_grade ?? '미확인'}</td></>}
      <td data-label="서버 판정">{browserOnly ? <span className="muted">기록 없음</span> : <Badge action={row.action} />}</td>
      <td data-label="확장 처리">{browserAction ? <div className="browser-outcome"><Badge action={browserAction} />{browserReason && <small>{browserReasons[browserReason] ?? browserReason}</small>}</div> : <span className="muted">미수신</span>}</td>
      <td data-label="전송 결과"><span className={`outcome-label ${outcomeKey(row.transmission_status) === 'UPSTREAM_UNCONFIRMED' ? 'text-amber' : ''}`}>{outcomes[outcomeKey(row.transmission_status)].label}</span></td>
      <td data-label="요청 시각" className="time-cell">{dateTime(row.created_at, true)}</td>
      <td><Button variant="ghost" size="icon" onClick={() => open(row.request_id)} aria-label={`요청 ${shortId(row.request_id)} 열기`}><Icon name="chevron" size={16} /></Button></td>
    </tr>; })}</tbody>
  </table></div>;
}

function DecisionChart({ data, select }: { data: Pick<Overview,'decisions'>; select: (action: Action) => void }) {
  const order: Action[] = ['ALLOW', 'MASK', 'BLOCK', 'HOLD', 'PENDING'];
  const total = order.reduce((sum, action) => sum + (data.decisions[action] || 0), 0);
  let offset = 0;
  const radius = 57;
  const circumference = 2 * Math.PI * radius;
  return <section className="panel decision-panel"><div className="panel-heading"><div><h2>요청별 판정 분포</h2><p>서버 판정을 집계합니다. 확장 기록만 있는 요청은 확장 처리 결과를 사용합니다.</p></div><Icon name="shield" size={20} /></div>
    <div className="decision-layout"><div className="donut-wrap"><svg viewBox="0 0 152 152" role="img" aria-label={`전체 요청 ${number(total)}건`}><circle cx="76" cy="76" r={radius} fill="none" stroke="#edf1ef" strokeWidth="18" />{order.map(action => {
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

function TransmissionPanel({ data, select }: { data: Pick<Overview,'transmissions'>; select: (outcome: Outcome) => void }) {
  const order: Outcome[] = ['UPSTREAM_RESPONDED', 'NOT_FORWARDED', 'UPSTREAM_UNCONFIRMED', 'PENDING'];
  if (data.transmissions.BROWSER_ONLY) order.push('BROWSER_ONLY');
  const max = Math.max(1, ...order.map(key => data.transmissions[key] || 0));
  return <section className="panel transmission-panel"><div className="panel-heading"><div><h2>실제 전송 관측</h2><p>정책 판정과 전송 결과를 구분합니다</p></div><Icon name="activity" size={20} /></div>
    <div className="transmission-bars">{order.map(key => <button className="transmission-row" key={key} onClick={() => select(key)}><span>{outcomes[key].label}</span><svg viewBox="0 0 180 8" preserveAspectRatio="none" aria-hidden="true"><rect width="180" height="8" rx="4" fill="#edf1ef" /><rect width={(data.transmissions[key] || 0) / max * 180} height="8" rx="4" fill={key === 'UPSTREAM_RESPONDED' ? '#16856c' : key === 'UPSTREAM_UNCONFIRMED' ? '#c79a4c' : '#a7b5b8'} /></svg><strong>{number(data.transmissions[key])}<small>건</small></strong></button>)}</div>
    <div className="panel-note"><Icon name="clock" size={16} /><span>응답 관측은 외부 서비스의 저장·학습 여부를 의미하지 않습니다.</span></div>
  </section>;
}

const seoulDate = new Intl.DateTimeFormat('sv-SE', {timeZone:'Asia/Seoul', year:'numeric', month:'2-digit', day:'2-digit'});
function movedDay(day: string, amount: number) {
  const date = new Date((day || seoulDate.format(new Date())) + 'T12:00:00Z');
  date.setUTCDate(date.getUTCDate()+amount);
  return date.toISOString().slice(0,10);
}
const sessionKey = 'n2sf-local-admin-session';
export function App() {
  const [signedIn,setSignedIn]=useState(()=>{try{return sessionStorage.getItem(sessionKey)==='open'}catch{return false}});
  function changeSession(open: boolean) {
    try { if(open) sessionStorage.setItem(sessionKey,'open'); else sessionStorage.removeItem(sessionKey); } catch { /* Keep the session in memory. */ }
    setSignedIn(open);
  }
  if(!signedIn)return <main className="entry-screen"><section className="entry-card"><div className="wordmark">N2SF <small>보안 콘솔</small></div><h1>관리자 로그인</h1><p>로컬 대시보드의 요청과 판정 기록을 확인합니다.</p><Button size="lg" className="w-full" onClick={()=>changeSession(true)}>관리자로 입장</Button></section></main>;
  return <Console logout={()=>changeSession(false)}/>;
}
function Console({logout}:{logout:()=>void}) {
  const [search,setSearch]=useState(()=>new URLSearchParams(location.search).get('q')?.slice(0,256) ?? '');
  const [page,setPage]=useState<Page>(() => {
    const requested = new URLSearchParams(location.search).get('page');
    return navigation.find(item => item.page === requested)?.page ?? (search ? 'requests' : 'overview');
  });
  const [day,setDay]=useState(()=>search?'':seoulDate.format(new Date()));
  const [pinned,setPinned]=useState(false);
  const [live,setLive]=useState(true);
  const [revision,refresh]=useState(0);
  const [signingOut,setSigningOut]=useState(false);
  const [signOutError,setSignOutError]=useState('');
  const [action,setAction]=useState(''),[outcome,setOutcome]=useState(''),[service,setService]=useState('');
  const [grade,setGrade]=useState('');
  const [filter,setFilter]=useState('all'),[offset,setOffset]=useState(0),[newest,setNewest]=useState(true);
  const [selected,setSelected]=useState<string|null>(()=>{const id=new URLSearchParams(location.search).get('request');return id&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)?id:null});
  const [trail,setTrail]=useState<Array<{id:string;analysis:string|null}>>([]);
  const [entryAnalysis,setEntryAnalysis]=useState<string|null>(null);
  const [entrySpans,setEntrySpans]=useState<SourceSpan[]>([]);
  const query=useDebounced(search);
  const params=new URLSearchParams();
  if(day)params.set('day',day);
  const isRequestList = page === 'requests' || page === 'classification' || page === 'risk' || page === 'events';
  const usesActivity = page === 'overview' || isRequestList;
  if(isRequestList && query)params.set('q',query);
  const archived=Boolean(day && day < seoulDate.format(new Date()));
  const endpoint=usesActivity?'/api/console/requests?'+params:null;
  const logs=useResource<{items:RequestRow[]}>(endpoint,revision,live&&!archived?LIVE_LOG_INTERVAL:0);
  const health=useResource<Health>('/health',revision,15000);
  const [scrolled,setScrolled]=useState(false);
  const [displayed,setDisplayed]=useState<{endpoint:string;items:RequestRow[]}|null>(null);
  useEffect(()=>{
    function track(){setScrolled(window.scrollY>60);}
    window.addEventListener('scroll',track,{passive:true});
    track();
    return ()=>window.removeEventListener('scroll',track);
  },[]);
  const reading=isRequestList && Boolean(selected || scrolled || offset || query || action || outcome || service || grade || filter!=='all' || !newest);
  const latest=logs.data?.items;
  useEffect(()=>{
    if(!latest || !endpoint)return;
    setDisplayed(previous=>reading && previous?.endpoint===endpoint ? previous : {endpoint,items:latest});
  },[latest,endpoint,reading]);
  const rows=useMemo(()=>{
    if(!reading || !latest || displayed?.endpoint!==endpoint || !displayed || latest===displayed.items)return latest;
    const updates=new Map(latest.map(row=>[row.request_id,row]));
    return displayed.items.flatMap(row=>updates.get(row.request_id)??[]);
  },[reading,latest,displayed,endpoint]);
  const pending=useMemo(()=>{
    if(!rows || !latest || rows===latest)return 0;
    const visibleIds=new Set(rows.map(r=>r.request_id));
    return latest.filter(r=>!visibleIds.has(r.request_id)).length;
  },[latest,rows]);
  function revealNew(){
    if(endpoint && latest)setDisplayed({endpoint,items:latest});
    setOffset(0);
    window.scrollTo({top:0});
  }
  const summary=useMemo(()=>{
    const decisions:Overview['decisions']={ALLOW:0,MASK:0,BLOCK:0,HOLD:0,PENDING:0};
    const transmissions:Overview['transmissions']={UPSTREAM_RESPONDED:0,NOT_FORWARDED:0,UPSTREAM_UNCONFIRMED:0,PENDING:0,BROWSER_ONLY:0};
    const services=new Map<string,number>();
    for(const row of rows??[]) {
      decisions[actionKey(row.action)]++;transmissions[outcomeKey(row.transmission_status)]++;
      const domain=row.browser_provider??row.destination_id??'미확인';
      services.set(domain,(services.get(domain)??0)+1);
    }
    return {decisions,transmissions,services:[...services].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]))};
  },[rows]);
  const securityActions = ['BLOCK', 'MASK', 'HOLD'];
  const pageRows = (rows ?? []).filter(row => {
    if (page === 'risk') return row.combination_risk;
    if (page === 'classification') return !grade || (row.original_grade ?? 'unknown') === grade;
    if (page === 'events') return [row.action, row.browser_action].some(value => value && securityActions.includes(value));
    return true;
  });
  const scoped=pageRows.filter(r=>(!action||actionKey(r.action)===action||(page==='events'&&r.browser_action===action))&&(!outcome||outcomeKey(r.transmission_status)===outcome)&&(!service||(r.browser_provider??r.destination_id??'미확인')===service));
  const risks=scoped.filter(r=>r.combination_risk), held=scoped.filter(r=>r.browser_action==='HOLD');
  const filtered=filter==='risk'?risks:filter==='hold'?held:scoped;
  const ordered=newest?filtered:[...filtered].reverse();
  const start=Math.min(offset,Math.max(0,Math.floor((ordered.length-1)/15)*15));
  const changeDate=(next:string)=>{setDay(next);setOffset(0)};
  function showPage(next: Page) {
    setPage(next); setAction(''); setOutcome(''); setService(''); setGrade('');
    setFilter('all'); setSearch(''); setOffset(0); setNewest(true); setPinned(false);
    const url = new URL(location.href);
    url.searchParams.delete('q');
    if (next === 'overview') url.searchParams.delete('page');
    else url.searchParams.set('page', next);
    history.replaceState(history.state, '', url);
    document.getElementById('main-content')?.focus({ preventScroll: true });
  }
  function showList(nextAction='',nextOutcome='',domain='',kind='all') {
    showPage('requests');setAction(nextAction);setOutcome(nextOutcome);setService(domain);setFilter(kind);
  }
  function open(id:string|null) {
    const url=new URL(location.href);
    if(id)url.searchParams.set('request',id);else url.searchParams.delete('request');
    window.history.replaceState(window.history.state,'',url);setSelected(id);
  }
  function close(){open(null);setEntryAnalysis(null);setEntrySpans([]);setTrail([]);}
  async function leaveConsole() {
    setSigningOut(true); setSignOutError('');
    try {
      const response = await fetch('/api/manage/session', { method: 'DELETE', credentials: 'same-origin', cache: 'no-store' });
      if (!response.ok && response.status !== 401 && response.status !== 404) throw new Error();
      logout();
    } catch { setSignOutError('관리자 세션을 종료하지 못했습니다. 다시 로그아웃해 주세요.'); }
    finally { setSigningOut(false); }
  }
  useEffect(()=>{const url=new URL(location.href);if(url.searchParams.has('q')&&(page!=='requests'||url.searchParams.get('q')!==search)){url.searchParams.delete('q');history.replaceState(history.state,'',url);}},[page,search]);
  const failure=logs.error?<ErrorPanel message={logs.error} retry={()=>refresh(v=>v+1)}/>:null;
  const stats=[['전체 요청',rows?.length,()=>showList()],['차단된 요청',summary.decisions.BLOCK,()=>showList('BLOCK')],['마스킹 판정',summary.decisions.MASK,()=>showList('MASK')],['전송 불확실',summary.transmissions.UPSTREAM_UNCONFIRMED,()=>showList('','UPSTREAM_UNCONFIRMED')]] as const;
  return <div className="app-shell console-shell"><a className="skip-link" href="#main-content">본문으로 이동</a>
    <aside className={'sidebar console-rail'+(pinned?' expanded':'')} onKeyDown={e=>{if(e.key==='Escape'){setPinned(false);document.getElementById('main-content')?.focus();}}}>
      <button className="rail-toggle" aria-label="메뉴 펼치기 또는 접기" aria-pressed={pinned} onClick={()=>setPinned(v=>!v)}><Icon name="layers"/><span>메뉴</span></button>
      <nav aria-label="주 메뉴" className="min-h-0 overflow-y-auto overflow-x-hidden">{navigation.map(n=><button key={n.page} aria-label={n.label} aria-current={n.page===page?'page':undefined} className={'nav-item '+(page===n.page?'selected':'')} onClick={()=>showPage(n.page)} title={n.label}><Icon name={n.icon}/><span>{n.label}</span></button>)}</nav>
      <div className="rail-foot"><div className="profile"><i/><div><strong>관리자 콘솔</strong><small>콘솔 사용 중</small></div></div><button className="nav-item" aria-label="로그아웃" disabled={signingOut} onClick={() => void leaveConsole()}><Icon name="arrow"/><span>로그아웃</span></button></div>
    </aside>
    <div className="workspace"><header className="topbar"><div className="wordmark">N2SF <small>보안 콘솔</small></div><span className={'connection-chip '+(health.data&&!health.error?'online':'offline')}><span/>{health.error?'API 연결 안 됨':health.data?'로컬 DB 연결됨':'연결 확인 중'}</span></header>
    <main id="main-content" tabIndex={-1}><div className="page-heading"><div className="title-live"><h1>{navigation.find(n=>n.page===page)?.label}</h1>{usesActivity&&<button className="live-switch" disabled={archived} aria-pressed={live&&!archived} onClick={()=>setLive(v=>!v)}>{archived?'지난 기록':live?'실시간':'일시 정지'}</button>}</div>{usesActivity&&<div className="date-tools"><button aria-label="이전 날짜" onClick={()=>changeDate(movedDay(day,-1))}>‹</button><input aria-label="조회 날짜 (한국 표준시)" type="date" value={day} onChange={e=>changeDate(e.target.value)}/><button aria-label="다음 날짜" onClick={()=>changeDate(movedDay(day,1))}>›</button><button onClick={()=>changeDate(day?'':seoulDate.format(new Date()))}>{day?'전체 기간':'오늘'}</button></div>}</div>
    {page==='overview'&&<>{failure}<div className="metrics">{stats.map(([label,n,fn],i)=><button key={label} className={'metric '+(!i?'primary-metric':'')} onClick={fn}><span className="metric-label">{label}</span><strong className="metric-value">{rows?number(n):'—'}<small>건</small></strong></button>)}</div>
      {rows&&<div className="overview-grid"><DecisionChart data={summary} select={a=>showList(a)}/><TransmissionPanel data={summary} select={o=>showList('',o)}/></div>}
      <section className="panel recent-panel"><div className="panel-heading"><h2>최근 요청</h2><Button variant="link" size="sm" onClick={()=>showList()}>전체 기록 보기</Button></div>{rows?.length?<RequestTable rows={rows.slice(0,6)} open={open} compact/>:logs.loading?<p role="status">기록을 불러오는 중입니다.</p>:!failure&&<Empty/>}</section>
      {rows&&<div className="overview-grid"><section className="panel"><h2>서비스별 요청</h2>{summary.services.length?summary.services.map(([domain,n])=><button className="service-row" key={domain} onClick={()=>showList('','',domain)}><span>{serviceName(domain)}<small>{domain}</small></span><progress value={n} max={rows.length}/><b>{number(n)}건</b></button>):<p className="muted">조회 기간에 요청이 없습니다.</p>}</section><section className="panel"><div className="panel-heading"><h2>정보결합 위험 요청</h2><Button variant="link" size="sm" onClick={()=>showPage('risk')}>전체 보기</Button></div>{rows.some(r=>r.combination_risk)?rows.filter(r=>r.combination_risk).slice(0,6).map(r=><button className="risk-row" key={r.request_id} onClick={()=>open(r.request_id)}>{serviceName(r.browser_provider??r.destination_id)} · {shortId(r.request_id)} <time>{dateTime(r.created_at)}</time></button>):<p className="muted">조회 기간에 기록된 정보결합 위험이 없습니다.</p>}</section></div>}</>}
    {isRequestList && <section className="panel records-panel">
      <div className="filters">
        {page === 'requests' && <div className="tabs-filter">
          {([['all','전체',scoped.length],['risk','정보결합 위험',risks.length],['hold','확장 보류',held.length]] as const).map(([key,label,n]) =>
            <button key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setOffset(0); }}>{label} {rows ? n : '—'}</button>)}
        </div>}
        {page === 'classification' && <label className="inline-flex items-center gap-2 text-sm font-medium">
          원문 등급
          <select className="rounded-md border border-solid border-input bg-background px-2 py-1.5" value={grade}
            onChange={event => { setGrade(event.target.value); setOffset(0); }}>
            <option value="">모든 등급</option>
            {['C', 'S', 'O'].map(value => <option key={value}>{value}</option>)}
            <option value="unknown">미확인</option>
          </select>
        </label>}
        <label className="search-box"><Icon name="search" size={16} /><input type="search" aria-label="요청 검색"
          placeholder="요청 ID, 사용자, 도메인 검색" value={search} onChange={event => { setSearch(event.target.value); setOffset(0); }} /></label>
      </div>
      <div className="list-options">
        <select aria-label={page === 'events' ? '보안 이벤트 유형' : '정책 판정 필터'} value={action}
          onChange={event => { setAction(event.target.value); setOffset(0); }}>
          <option value="">{page === 'events' ? '모든 보안 이벤트' : '모든 판정'}</option>
          {Object.entries(actions).filter(([key]) => page !== 'events' || securityActions.includes(key))
            .map(([key,value]) => <option key={key} value={key}>{value.label}</option>)}
        </select>
        <select aria-label="전송 결과 필터" value={outcome} onChange={event => { setOutcome(event.target.value); setOffset(0); }}>
          <option value="">모든 전송 결과</option>
          {Object.entries(outcomes).map(([key,value]) => <option key={key} value={key}>{value.label}</option>)}
        </select>
        {service && <Button variant="ghost" size="sm" onClick={() => { setService(''); setOffset(0); }}>{service} ×</Button>}
        <Button variant="ghost" size="sm" onClick={() => { setNewest(value => !value); setOffset(0); }}>{newest ? '최신순 ↓' : '과거순 ↑'}</Button>
      </div>
      {pending > 0 && <div className="pending-logs" role="status"><Button variant="link" size="sm" onClick={revealNew}>새 기록 {number(pending)}건 반영</Button></div>}
      {failure ?? (ordered.length
        ? <RequestTable rows={ordered.slice(start,start+15)} open={open} grades={page === 'classification'} />
        : logs.loading ? <p role="status">기록을 불러오는 중입니다.</p>
          : <Empty title={page === 'risk' ? '조건에 맞는 정보결합 위험 기록이 없습니다' : page === 'events' ? '조건에 맞는 보안 이벤트가 없습니다' : '조건에 맞는 요청이 없습니다'} description="조회 날짜 또는 필터를 변경해 보세요." />)}
      <div className="pagination"><span>{ordered.length ? start+1 : 0}–{Math.min(start+15,ordered.length)} / {ordered.length}건</span>
        <div><Button variant="outline" size="sm" disabled={!start} onClick={() => setOffset(start-15)}>이전</Button>
          <Button variant="outline" size="sm" disabled={start+15 >= ordered.length} onClick={() => setOffset(start+15)}>다음</Button></div>
      </div>
    </section>}
    {signOutError && <p role="alert" className="text-sm text-destructive">{signOutError}</p>}
    {page === 'policy' && <PolicyPage />}
    {page === 'clients' && <ClientsPage />}
    {page === 'evaluation' && <EvaluationPage />}
    </main></div>{selected&&<DetailDialog key={selected} requestId={selected} revision={revision} onClose={close} initialAnalysis={entryAnalysis} initialSpans={entrySpans} focusSection={page === 'classification' || page === 'risk' ? page : undefined}
      onRelated={(id,analysis,from,spans)=>{setTrail(t=>[...t,{id:selected,analysis:from}]);setEntryAnalysis(analysis);setEntrySpans(spans);open(id)}}
      onBack={trail.length?()=>{const prev=trail[trail.length-1];setTrail(t=>t.slice(0,-1));setEntryAnalysis(prev.analysis);setEntrySpans([]);open(prev.id)}:undefined}
      onDay={next=>{close();changeDate(next);showList()}}/>}</div>;
}
