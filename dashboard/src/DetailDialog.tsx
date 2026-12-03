import { useEffect, useRef, useState } from 'react';
import { LIVE_LOG_INTERVAL, useResource } from './api';
import { Badge, ErrorPanel } from './App';
import { ClassificationSection } from './ClassificationSection';
import { QwenAnalysisSection } from './QwenAnalysisSection';
import { classificationsFor } from './classification';
import { actions, actionKey, analysisLabels, dateTime, outcomeKey, outcomes, policyReason, shortId, spanText } from './format';
import { analysisLabel, bodiesFor, bodyLabel } from './difc';
import { DecisionComparison, NoticeFlow } from './DecisionComparison';
import { CombinationGraph, MarkedText, recordedSpans } from './CombinationGraph';
import type { RelatedRequest } from './CombinationGraph';
import { assessmentsFor } from './risk';
import { RiskSection } from './RiskSection';
import { Icon } from './icons';
import type { IconName } from './icons';
import type { AnalysisRecord, DecisionRecord, Entity, RequestDetail, SecurityGrade, SourceSpan, Statement } from './types';

const issueLabels: Record<string, string> = {
  unverified_scope: '수신 범위 미확인', history_unverified: '이력 연속성 미확인', history_lost: '이력 공백', storage_limit: '저장 한도', route_mismatch: '수신 범위 불일치', delivery_unknown: '전송 여부 불확실', reservation_active: '전송 진행 중', analysis_missing: '분석 결과 없음', analysis_partial: '분석 일부 미완료', analysis_failed: '분석 실패', incomplete: '검사 미완료', invalid_data: '유효하지 않은 분석', processing_error: '처리 오류', analysis_unavailable: '분석 결과 미확인', unverified_delivery: '전달 증빙 미확인', delivery_unverified: '전달 증빙 미확인',
};

function AnalysisView({ record, label, detail, open, inherited }: { record: AnalysisRecord; label: string; detail:RequestDetail; open:RelatedRequest; inherited:SourceSpan[] }) {
  const result = record.result;
  const [selection, setHighlight] = useState<SourceSpan[] | null>(null);
  const defaultSpans=[...recordedSpans(record),...inherited.filter(s=>s.input_id===record.result.input.input_id)];
  const highlight=selection??defaultSpans;
  const decisions=detail.decisions;
  const entities = result.entities ?? [];
  const mentions = result.mentions ?? [];
  const statements = result.statements ?? [];
  const entitySpans = (entity: Entity) => mentions.filter(mention => entity.mention_ids.includes(mention.mention_id)).map(mention => mention.source_span);
  const statementSpans = (statement: Statement, visited = new Set<string>()): SourceSpan[] => {
    if (visited.has(statement.statement_id)) return [];
    visited.add(statement.statement_id);
    return [
      ...(statement.source_spans ?? []),
      ...(statement.derived_from ?? []).flatMap(id => {
        const predecessor = statements.find(item => item.statement_id === id);
        return predecessor ? statementSpans(predecessor, visited) : [];
      }),
    ];
  };
  const entityName = (entityId: string) => {
    const entity = entities.find(item => item.entity_id === entityId);
    if (!entity) return shortId(entityId);
    const first = entitySpans(entity)[0];
    return first ? spanText(result.input.text, first.start, first.end) : entity.identifiers?.[0]?.value || entity.entity_type || shortId(entityId);
  };
  return <div className="analysis-view"><div className="analysis-summary"><span className={`badge ${result.status === 'success' ? 'green' : result.status === 'failed' ? 'red' : 'amber'}`}>{analysisLabels[result.status] || '상태 미확인'}</span><span>개체 {entities.length}개</span><span>관계·속성 {statements.length}개</span></div>
    <div className="section-label"><h3>{label}</h3>{highlight.length > 0 && <button className="text-button" onClick={() => setHighlight(selection===null?[]:null)}>{selection===null ? '강조 해제' : '판정 근거 보기'}</button>}</div><div className="source-text"><MarkedText text={result.input.text} spans={highlight} /></div>
    <CombinationGraph record={record} detail={detail} open={open}/>
    <RiskSection records={[record]} decisions={decisions} />
    <ClassificationSection record={record} />
    {(result.issues ?? []).length > 0 && <div className="coverage-note"><Icon name="alert" size={17} /><div><strong>분석에 확인이 필요한 부분이 있습니다</strong><p>{result.issues.map(issue => issueLabels[issue] || issue).join(' · ')}</p></div></div>}
    <section className="analysis-section"><h3>추출된 개체 <span>{entities.length}</span></h3>{entities.length ? <div className="entity-list">{entities.map(entity => <button key={entity.entity_id} className="entity-pill" onClick={() => setHighlight(entitySpans(entity))}><span>{entityName(entity.entity_id)}</span><small>{entity.entity_type}</small></button>)}</div> : <p className="muted">추출된 개체가 없습니다.</p>}</section>
    <section className="analysis-section"><h3>관계와 속성 <span>{statements.length}</span></h3><p className="section-description">항목을 선택하면 입력 문장에서 근거를 확인할 수 있습니다.</p>{statements.length ? <div className="statement-list">{statements.map(statement => <button key={statement.statement_id} className="statement" onClick={() => setHighlight(statementSpans(statement))}><div className="statement-triple"><strong>{entityName(statement.subject.entity_id)}</strong><span className="predicate">{statement.predicate}</span><strong>{statement.object.kind === 'entity' ? entityName(statement.object.entity_id) : String(statement.object.value)}</strong></div><div className="statement-meta"><span>{statement.polarity === 'negative' ? '부정' : '긍정'}</span><span>{statement.certainty === 'certain' ? '확실' : statement.certainty === 'uncertain' ? '불확실' : '확실성 미확인'}</span>{statement.is_hypothetical && <span>가정</span>}<span>{statement.origin === 'inferred' ? '추론' : '원문 추출'}</span></div></button>)}</div> : <p className="muted">추출된 관계·속성이 없습니다.</p>}</section>
    <dl className="analysis-identifiers"><dt>분석 ID</dt><dd className="mono">{record.analysis_id}</dd><dt>분석기</dt><dd>{result.metadata.analyzer}{result.metadata.analyzer_version ? ` · ${result.metadata.analyzer_version}` : ''}</dd><dt>결과 구조 버전</dt><dd>{result.schema_version}</dd></dl>
  </div>;
}

function DifcBody({ label, version, analysis, basis, grade, effective, onSelectAnalysis }: {
  label: string;
  version: number;
  analysis: AnalysisRecord | undefined;
  basis: string | null;
  grade: SecurityGrade | null;
  effective: SecurityGrade | null;
  onSelectAnalysis: (id: string) => void;
}) {
  return <>
    <dt>{label} · v{version}</dt>
    <dd>
      {analysis ? <button className="text-button" onClick={() => onSelectAnalysis(analysis.analysis_id)}>
        {label} 분석 열기 · {shortId(analysis.analysis_id)}
      </button> : '연결된 분석 없음'}
      {analysis && analysis.analysis_id === basis && <span> · 판정 근거</span>}
      <div>기본 등급 {grade ?? '미확인'} · 유효 등급 {effective ?? '미확인'}</div>
    </dd>
  </>;
}

function DecisionDetails({ decision, analyses, onSelectAnalysis }: {
  decision: DecisionRecord;
  analyses: AnalysisRecord[];
  onSelectAnalysis: (id: string) => void;
}) {
  const difc = decision.difc;
  const bodies = difc ? bodiesFor(difc) : [];
  const reason = policyReason(decision.reason_code);
  return <div className="decision-detail">
    <div><Badge action={decision.action} /><small>{dateTime(decision.created_at, true)}</small></div>
    <dl>
      <dt>사유</dt><dd>{reason !== decision.reason_code && <>{reason} </>}<code>{decision.reason_code}</code></dd>
      {difc ? <>
        <dt>DIFC 정책</dt><dd className="mono">{difc.policy_id}</dd>
        {bodies.map(body => <DifcBody key={body.body_version} label={bodyLabel(body.body_version, difc, decision.action)} version={body.body_version}
          analysis={analyses.find(item => item.analysis_id === body.analysis_id &&
            item.variant === (body.body_version === difc.original_body_version ? 'original' : 'masked'))}
          basis={decision.analysis_id} grade={body.original_grade} effective={body.effective_grade}
          onSelectAnalysis={onSelectAnalysis} />)}
        {!bodies.length && <><dt>본문 버전</dt><dd>검사한 본문 없음</dd></>}
        {!decision.analysis_id && <><dt>최종 판정 근거</dt><dd>연결된 분석 없음</dd></>}
      </> : <>
        <dt>보안등급</dt><dd>{decision.original_grade ?? '미수신'} <span className="muted">/ 최종</span> {decision.effective_grade ?? '미수신'}</dd>
        <dt>정책 버전</dt><dd>{decision.policy_version || '미수신'}</dd>
      </>}
      <dt>판정 ID</dt><dd className="mono">{decision.decision_id}</dd>
    </dl>
  </div>;
}

export function FlowView({ detail, onSelectAnalysis, onOpenRequest }: {
  detail: RequestDetail;
  onSelectAnalysis: (id: string) => void;
  onOpenRequest: (id: string) => void;
}) {
  const lastEvent=detail.transmission_events.at(-1);
  const transport=lastEvent?outcomeKey(lastEvent.outcome):detail.browser_observations?.length||detail.browser_decision?'BROWSER_ONLY':'PENDING';
  const riskRecord=detail.analyses.find(r=>['potential','confirmed'].includes(assessmentsFor(r)[0]?.risk??''));
  const analysis=detail.qwen_analysis ?? detail.gemini_analysis;
  const review=analysis?.combination_review;
  const qwenRisk=detail.server_decision?.reason_code==='qwen_combination_blocked'
    || ((review?.reviewed_original_grade ?? analysis?.classification?.recommended_grade)==='O' && ['C','S'].includes(review?.effective_grade??''));
  const riskLink=(riskRecord||qwenRisk)&&<div className="risk-shortcut"><strong>정보결합 위험</strong><button className="text-button" onClick={()=>onSelectAnalysis(riskRecord?.analysis_id??'')}>근거 보기</button></div>;
  const observed=<section className="actual-outcome"><span>실제 전송 관측</span><strong>{outcomes[transport].label}</strong><small>{outcomes[transport].description}</small></section>;
  const auditEvidence=<details className="flow-evidence"><summary>분석 기록 요약</summary><QwenAnalysisSection detail={detail}/><RiskSection records={detail.analyses} decisions={detail.decisions} serverSource={detail.server_decision?.source}/></details>;
  const hasBrowserOrServer = !!(detail.server_decision || detail.browser_decision || detail.browser_observations?.length || detail.decisions.length);
  if (hasBrowserOrServer && !detail.analyses.length && !detail.decisions.length && !detail.transmission_events.length
      && !detail.exposure.confirmed && !detail.exposure.uncertain && !detail.exposure.issues.length) {
    return <div className="flow-view"><NoticeFlow detail={detail} onOpenRequest={onOpenRequest} /><DecisionComparison detail={detail} />
      {observed}{riskLink}{auditEvidence}<div className="detail-footnote"><Icon name="activity" size={17} />
      <span>외부 서비스의 수신 여부를 확인할 전송 기록이 없습니다.</span></div></div>;
  }
  const original = detail.analyses.find(item => item.variant === 'original');
  const masked = detail.analyses.filter(item => item.variant === 'masked').at(-1);
  const timeline: Array<{
    id: string; time: string; title: string; description: string; icon: IconName; tone: string;
    classificationSummary?: string;
  }> = [
    { id: 'request', time: detail.request.created_at, title: '요청 수신', description: `${detail.request.destination_id || '목적지 미확인'} · ${detail.request.principal_id || '사용자 미확인'}`, icon: 'file', tone: 'neutral' },
    ...detail.analyses.map(item => {
      const results = classificationsFor(item);
      let classificationSummary = '분류 결과 미수신';
      if (results.length === 1) {
        const [result] = results;
        classificationSummary = `권고 등급 ${result.recommended_grade ?? '미결정'} · ${result.review_required ? '검토 필요' : '검토 불필요'}`;
      } else if (results.length > 1) {
        classificationSummary = `분류 결과 ${results.length}건`;
      }
      return {
        id: item.analysis_id,
        time: item.result.input.context.received_at || detail.request.created_at,
        title: `${analysisLabel(item, detail.decisions)} ${analysisLabels[item.result.status] || '분석'}`,
        description: `개체 ${item.result.entities?.length || 0}개 · 관계·속성 ${item.result.statements?.length || 0}개`,
        icon: 'layers' as const,
        tone: item.result.status === 'success' ? 'green' : 'amber',
        classificationSummary,
      };
    }),
    ...detail.decisions.map(item => ({ id: item.decision_id, time: item.created_at, title: `${actions[actionKey(item.action)].label} 판정`, description: policyReason(item.reason_code), icon: 'shield' as const, tone: actions[actionKey(item.action)].tone })),
    ...detail.transmission_events.map(item => ({ id: item.event_id, time: item.observed_at, title: outcomes[outcomeKey(item.outcome)].label, description: `${outcomes[outcomeKey(item.outcome)].description}${item.upstream_status ? ` HTTP ${item.upstream_status}` : ''}`, icon: 'activity' as const, tone: outcomes[outcomeKey(item.outcome)].tone })),
  ];
  // Logical stage order is kept because ingestion and observation timestamps can differ.
  return <div className="flow-view"><NoticeFlow detail={detail} onOpenRequest={onOpenRequest} />{hasBrowserOrServer && <DecisionComparison detail={detail} />}{observed}{riskLink}<div className="exposure-summary"><div><span>확인된 전달 이력</span><strong>{detail.exposure.confirmed}<small>건</small></strong></div><div><span>노출 여부 불확실</span><strong className={detail.exposure.uncertain ? 'text-amber' : ''}>{detail.exposure.uncertain}<small>건</small></strong></div></div>
    {detail.exposure.issues.length > 0 && <div className="coverage-note"><Icon name="alert" size={18} /><div><strong>누적 이력에 검사 공백이 있습니다</strong><p>{detail.exposure.issues.map(issue => issueLabels[issue] || issue).join(' · ')}</p></div></div>}
    {auditEvidence}
    <section className="timeline-section">
      <h3>처리 과정</h3>
      <ol className="timeline">{timeline.map(item => <li key={item.id}>
        <span className={`timeline-node ${item.tone}`}><Icon name={item.icon} size={16} /></span>
        <div>
          <div className="timeline-title"><strong>{item.title}</strong><time>{dateTime(item.time)}</time></div>
          <p>{item.description}</p>
          {item.classificationSummary && <button className="text-button classification-link"
            aria-label={`${item.title} 분류 상세 · ${item.classificationSummary}`}
            onClick={() => onSelectAnalysis(item.id)}>
            {item.classificationSummary} <span aria-hidden="true">›</span>
          </button>}
        </div>
      </li>)}</ol>
    </section>
    {!detail.decisions.some(decision => decision.difc) && (original || masked) && <section className="payload-comparison"><h3>입력 내용</h3>{original && <div><span className="payload-label">원본</span><p>{original.result.input.text}</p></div>}{masked && <div className="masked-payload"><span className="payload-label">마스킹본</span><p>{masked.result.input.text}</p></div>}</section>}
    <section className="decision-details"><h3>정책 판정 기록</h3>{detail.decisions.length
      ? detail.decisions.map(decision => <DecisionDetails key={decision.decision_id} decision={decision}
          analyses={detail.analyses} onSelectAnalysis={onSelectAnalysis} />)
      : <p className="muted">정책 판정이 아직 도착하지 않았습니다.</p>}</section>
    <div className="detail-footnote"><Icon name="activity" size={17} /><span>응답 관측과 실제 전달 증빙은 별도로 기록됩니다. 외부 서비스의 저장·학습 여부는 이 화면에서 확정하지 않습니다.</span></div>
  </div>;
}

export function DetailDialog({ requestId, onClose, revision, initialAnalysis, initialSpans=[], focusSection, onRelated, onBack, onDay }: { requestId: string; onClose: () => void; revision: number; initialAnalysis:string|null; initialSpans?:SourceSpan[]; focusSection?: 'classification' | 'risk'; onRelated:RelatedRequest; onBack?:()=>void; onDay:(day:string)=>void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [tab, setTab] = useState<'flow' | 'analysis' | 'json'>(initialAnalysis || focusSection ? 'analysis' : 'flow');
  const [analysisId, setAnalysisId] = useState<string | null>(initialAnalysis);
  const [retry, setRetry] = useState(0);
  const detail = useResource<RequestDetail>(`/api/console/requests/${encodeURIComponent(requestId)}`, revision + retry, LIVE_LOG_INTERVAL);
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    dialog.current?.showModal();
    return () => { document.body.style.overflow = overflow; previous?.focus(); };
  }, []);
  const current = detail.data;
  const destination = current?.server_decision?.provider ?? current?.browser_observations?.[0]?.provider ?? current?.request.destination_id;
  const selectedAnalysis = analysisId
    ? current?.analyses.find(item => item.analysis_id === analysisId)
    : current?.analyses.find(item => {
      if (focusSection === 'risk') return assessmentsFor(item).some(a => a.risk === 'confirmed' || a.risk === 'potential');
      return focusSection === 'classification' && item.variant === 'original' && classificationsFor(item).length > 0;
    }) ?? current?.analyses[0];
  function openAnalysis(id: string) {
    setAnalysisId(id);
    setTab('analysis');
    dialog.current?.querySelector<HTMLButtonElement>('#tab-analysis')?.focus();
  }
  function download() {
    if (detail.raw === null) return;
    const blob = new Blob([detail.raw], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `n2sf-request-${current?.request.request_id ?? requestId}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return <dialog className="detail-dialog" ref={dialog} aria-labelledby="detail-title" onCancel={event => { event.preventDefault(); onClose(); }} onClick={event => { if (event.target === event.currentTarget) onClose(); }}><div className="detail-sheet"><header className="detail-header"><div><button className="text-button" onClick={onBack??onClose}>{onBack?'이전 요청으로':'목록'}</button><h2 id="detail-title">요청 상세</h2><p className="mono">{current?.request.request_id ?? requestId}</p></div><div className="detail-header-tools">{current&&<input type="date" aria-label="상세 화면에서 로그 날짜 변경" value={new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Seoul'}).format(new Date(current.request.created_at))} onChange={e=>{if(e.target.value)onDay(e.target.value)}}/>}<button className="icon-button" disabled={detail.loading} onClick={() => setRetry(value => value + 1)} aria-label="요청 상세 새로고침"><Icon name="refresh" size={18} /></button><button className="icon-button close-detail" onClick={onClose} aria-label="요청 상세 닫기"><Icon name="close" size={22} /></button></div></header>
    {detail.loading && !current ? <div className="table-loading" role="status">요청의 처리 기록을 불러오는 중입니다.</div> : detail.error ? <div className="detail-padding"><ErrorPanel message={detail.error} retry={() => setRetry(value => value + 1)} /></div> : current && <>
      <div className="detail-meta">
        <div><span>사용자</span><strong>{current.request.principal_id || '미확인'}</strong></div>
        <div><span>LLM 세션</span><strong>{current.request.session_id || '미확인'}</strong></div>
        <div><span>기관</span><strong>{current.request.organization_id || '미확인'}</strong></div>
        <div><span>목적지</span><strong>{destination || '미확인'}</strong></div>
        <div><span>요청 시각</span><strong>{dateTime(current.request.created_at, true)}</strong></div>
        <div><span>수신 범위</span><strong>{current.request.recipient_scope_id || '미확인'}</strong></div>
      </div>
      <div className="detail-tabs" role="tablist" aria-label="요청 상세 항목">{([{ key: 'flow', label: '처리 흐름' }, { key: 'analysis', label: '분석 결과' }, { key: 'json', label: '원본 JSON' }] as const).map(item => <button role="tab" aria-selected={tab === item.key} aria-controls={`panel-${item.key}`} id={`tab-${item.key}`} key={item.key} onClick={() => setTab(item.key)}>{item.label}</button>)}</div>
      <div className="detail-content" role="tabpanel" aria-labelledby={`tab-${tab}`} id={`panel-${tab}`}>
        {tab === 'flow' && <FlowView detail={current} onSelectAnalysis={openAnalysis} onOpenRequest={id => onRelated(id, null, null, [])} />}
        {tab === 'analysis' && <QwenAnalysisSection detail={current} />}
        {tab === 'analysis' && focusSection === 'risk' && !selectedAnalysis &&
          <RiskSection records={[]} decisions={current.decisions} serverSource={current.server_decision?.source} />}
        {tab === 'analysis' && (selectedAnalysis ? <>
          <label className="analysis-selector" htmlFor="analysis-record"><span>분석 기록</span>
            <select id="analysis-record" aria-label="분석 기록" value={selectedAnalysis.analysis_id}
              onChange={event => setAnalysisId(event.target.value)}>
              {current.analyses.map(item => <option key={item.analysis_id} value={item.analysis_id}>
                {analysisLabel(item, current.decisions)} · {analysisLabels[item.result.status]} · {shortId(item.analysis_id)}
              </option>)}
            </select>
          </label>
          <AnalysisView record={selectedAnalysis} label={analysisLabel(selectedAnalysis, current.decisions)} detail={current} open={onRelated} inherited={selectedAnalysis.analysis_id===initialAnalysis?initialSpans:[]} key={selectedAnalysis.analysis_id} />
        </> : !(current.qwen_analysis ?? current.gemini_analysis) && <div className="empty-state"><Icon name="layers" size={25} /><strong>분석 결과가 아직 없습니다</strong><p>분석 결과가 수신되면 원문 근거와 관계를 확인할 수 있습니다.</p></div>)}
        {tab === 'json' && <><div className="json-heading"><p>이 요청에 연결된 API 응답 원문입니다.</p><button className="button small" onClick={download}><Icon name="download" size={16} />JSON 내려받기</button></div><pre className="json-block" tabIndex={0}>{detail.raw}</pre></>}
      </div>
    </>}
  </div></dialog>;
}
