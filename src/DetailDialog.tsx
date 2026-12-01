import { useEffect, useRef, useState } from 'react';
import { useResource } from './api';
import { Badge, ErrorPanel } from './App';
import { ClassificationSection } from './ClassificationSection';
import { classificationsFor } from './classification';
import { actions, actionKey, analysisLabels, browserReasons, dateTime, outcomeKey, outcomes, shortId, spanText } from './format';
import { Icon } from './icons';
import type { IconName } from './icons';
import type { AnalysisRecord, Entity, RequestDetail, SourceSpan, Statement } from './types';

const issueLabels: Record<string, string> = {
  unverified_scope: '수신 범위 미확인', history_unverified: '이력 연속성 미확인', history_lost: '이력 공백', storage_limit: '저장 한도', route_mismatch: '수신 범위 불일치', delivery_unknown: '전송 여부 불확실', reservation_active: '전송 진행 중', analysis_missing: '분석 결과 없음', analysis_partial: '분석 일부 미완료', analysis_failed: '분석 실패', incomplete: '검사 미완료', invalid_data: '유효하지 않은 분석', processing_error: '처리 오류', analysis_unavailable: '분석 결과 미확인', unverified_delivery: '전달 증빙 미확인', delivery_unverified: '전달 증빙 미확인',
};

function MarkedText({ text, spans }: { text: string; spans: SourceSpan[] }) {
  const points = Array.from(text);
  const covered = new Set<number>();
  for (const span of spans) for (let index = Math.max(0, span.start); index < Math.min(points.length, span.end); index++) covered.add(index);
  const runs: Array<{ highlighted: boolean; text: string }> = [];
  points.forEach((point, index) => {
    const highlighted = covered.has(index);
    const last = runs[runs.length - 1];
    if (last && last.highlighted === highlighted) last.text += point;
    else runs.push({ highlighted, text: point });
  });
  return <>{runs.map((run, index) => run.highlighted ? <mark key={index}>{run.text}</mark> : <span key={index}>{run.text}</span>)}</>;
}

function AnalysisView({ record }: { record: AnalysisRecord }) {
  const result = record.result;
  const [highlight, setHighlight] = useState<SourceSpan[]>([]);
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
    <div className="section-label"><h3>{record.variant === 'masked' ? '마스킹본' : '원본 입력'}</h3>{highlight.length > 0 && <button className="text-button" onClick={() => setHighlight([])}>강조 해제</button>}</div><div className="source-text"><MarkedText text={result.input.text} spans={highlight} /></div>
    <ClassificationSection record={record} />
    {(result.issues ?? []).length > 0 && <div className="coverage-note"><Icon name="alert" size={17} /><div><strong>분석에 확인이 필요한 부분이 있습니다</strong><p>{result.issues.map(issue => issueLabels[issue] || issue).join(' · ')}</p></div></div>}
    <section className="analysis-section"><h3>추출된 개체 <span>{entities.length}</span></h3>{entities.length ? <div className="entity-list">{entities.map(entity => <button key={entity.entity_id} className="entity-pill" onClick={() => setHighlight(entitySpans(entity))}><span>{entityName(entity.entity_id)}</span><small>{entity.entity_type}</small></button>)}</div> : <p className="muted">추출된 개체가 없습니다.</p>}</section>
    <section className="analysis-section"><h3>관계와 속성 <span>{statements.length}</span></h3><p className="section-description">항목을 선택하면 입력 문장에서 근거를 확인할 수 있습니다.</p>{statements.length ? <div className="statement-list">{statements.map(statement => <button key={statement.statement_id} className="statement" onClick={() => setHighlight(statementSpans(statement))}><div className="statement-triple"><strong>{entityName(statement.subject.entity_id)}</strong><span className="predicate">{statement.predicate}</span><strong>{statement.object.kind === 'entity' ? entityName(statement.object.entity_id) : String(statement.object.value)}</strong></div><div className="statement-meta"><span>{statement.polarity === 'negative' ? '부정' : '긍정'}</span><span>{statement.certainty === 'certain' ? '확실' : statement.certainty === 'uncertain' ? '불확실' : '확실성 미확인'}</span>{statement.is_hypothetical && <span>가정</span>}<span>{statement.origin === 'inferred' ? '추론' : '원문 추출'}</span></div></button>)}</div> : <p className="muted">추출된 관계·속성이 없습니다.</p>}</section>
    <dl className="analysis-identifiers"><dt>분석 ID</dt><dd className="mono">{record.analysis_id}</dd><dt>분석기</dt><dd>{result.metadata.analyzer}{result.metadata.analyzer_version ? ` · ${result.metadata.analyzer_version}` : ''}</dd><dt>결과 구조 버전</dt><dd>{result.schema_version}</dd></dl>
  </div>;
}

function FlowView({ detail, onSelectAnalysis }: { detail: RequestDetail; onSelectAnalysis: (id: string) => void }) {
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
        title: `${item.variant === 'masked' ? '마스킹본' : '원본'} ${analysisLabels[item.result.status] || '분석'}`,
        description: `개체 ${item.result.entities?.length || 0}개 · 관계·속성 ${item.result.statements?.length || 0}개`,
        icon: 'layers' as const,
        tone: item.result.status === 'success' ? 'green' : 'amber',
        classificationSummary,
      };
    }),
    ...detail.decisions.map(item => ({ id: item.decision_id, time: item.created_at, title: `${actions[actionKey(item.action)].label} 판정`, description: item.reason_code, icon: 'shield' as const, tone: actions[actionKey(item.action)].tone })),
    ...detail.transmission_events.map(item => ({ id: item.event_id, time: item.observed_at, title: outcomes[outcomeKey(item.outcome)].label, description: `${outcomes[outcomeKey(item.outcome)].description}${item.upstream_status ? ` HTTP ${item.upstream_status}` : ''}`, icon: 'activity' as const, tone: outcomes[outcomeKey(item.outcome)].tone })),
  ];
  // Logical stage order is kept because ingestion and observation timestamps can differ.
  return <div className="flow-view"><div className="exposure-summary"><div><span>확인된 전달 이력</span><strong>{detail.exposure.confirmed}<small>건</small></strong></div><div><span>노출 여부 불확실</span><strong className={detail.exposure.uncertain ? 'text-amber' : ''}>{detail.exposure.uncertain}<small>건</small></strong></div></div>
    {detail.exposure.issues.length > 0 && <div className="coverage-note"><Icon name="alert" size={18} /><div><strong>누적 이력에 검사 공백이 있습니다</strong><p>{detail.exposure.issues.map(issue => issueLabels[issue] || issue).join(' · ')}</p></div></div>}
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
    {(original || masked) && <section className="payload-comparison"><h3>입력 내용</h3>{original && <div><span className="payload-label">원본</span><p>{original.result.input.text}</p></div>}{masked && <div className="masked-payload"><span className="payload-label">마스킹본</span><p>{masked.result.input.text}</p></div>}</section>}
    <section className="decision-details"><h3>정책 판정 기록</h3>{detail.decisions.length ? detail.decisions.map(decision => <div className="decision-detail" key={decision.decision_id}><div><Badge action={decision.action} /><small>{dateTime(decision.created_at, true)}</small></div><dl><dt>사유</dt><dd className="mono">{decision.reason_code}</dd><dt>보안등급</dt><dd>{decision.original_grade ?? '미수신'} <span className="muted">/ 최종</span> {decision.effective_grade ?? '미수신'}</dd><dt>정책 버전</dt><dd>{decision.policy_version || '미수신'}</dd><dt>판정 ID</dt><dd className="mono">{decision.decision_id}</dd></dl></div>) : <p className="muted">정책 판정이 아직 도착하지 않았습니다.</p>}</section>
    <div className="detail-footnote"><Icon name="activity" size={17} /><span>응답 관측과 실제 전달 증빙은 별도로 기록됩니다. 외부 서비스의 저장·학습 여부는 이 화면에서 확정하지 않습니다.</span></div>
  </div>;
}

export function DetailDialog({ requestId, onClose, revision }: { requestId: string; onClose: () => void; revision: number }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [tab, setTab] = useState<'flow' | 'analysis' | 'json'>('flow');
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const detail = useResource<RequestDetail>(`/api/requests/${encodeURIComponent(requestId)}`, revision + retry);
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    dialog.current?.showModal();
    return () => { document.body.style.overflow = overflow; previous?.focus(); };
  }, []);
  const current = detail.data;
  const selectedAnalysis = current?.analyses.find(item => item.analysis_id === analysisId) ?? current?.analyses[0];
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
    link.download = `n2sf-request-${requestId}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return <dialog className="detail-dialog" ref={dialog} aria-labelledby="detail-title" onCancel={event => { event.preventDefault(); onClose(); }} onClick={event => { if (event.target === event.currentTarget) onClose(); }}><div className="detail-sheet"><header className="detail-header"><div><div className="eyebrow">REQUEST DETAIL</div><h2 id="detail-title">요청 상세</h2><p className="mono">{requestId}</p></div><button className="icon-button close-detail" onClick={onClose} aria-label="요청 상세 닫기"><Icon name="close" size={22} /></button></header>
    {detail.loading && !current ? <div className="table-loading" role="status">요청의 처리 기록을 불러오는 중입니다.</div> : detail.error ? <div className="detail-padding"><ErrorPanel message={detail.error} retry={() => setRetry(value => value + 1)} /></div> : current?.browser_decision ? <section className="detail-padding">
      <h3>크롬 확장 판정</h3><Badge action={current.browser_decision.action} />
      <dl className="analysis-identifiers"><dt>서비스</dt><dd>{current.request.destination_id}</dd>
        <dt>판정 시각</dt><dd>{dateTime(current.request.created_at, true)}</dd>
        <dt>사유</dt><dd>{browserReasons[current.browser_decision.reason]}</dd>
        <dt>전송 관측</dt><dd>{outcomes.BROWSER_ONLY.description}</dd>
      </dl>
    </section> : current && <>
      <div className="detail-meta"><div><span>사용자</span><strong>{current.request.principal_id || '미확인'}</strong></div><div><span>목적지</span><strong>{current.request.destination_id || '미확인'}</strong></div><div><span>요청 시각</span><strong>{dateTime(current.request.created_at, true)}</strong></div><div><span>수신 범위</span><strong>{current.request.recipient_scope_id || '미확인'}</strong></div></div>
      <div className="detail-tabs" role="tablist" aria-label="요청 상세 항목">{([{ key: 'flow', label: '처리 흐름' }, { key: 'analysis', label: '분석 결과' }, { key: 'json', label: '원본 JSON' }] as const).map(item => <button role="tab" aria-selected={tab === item.key} aria-controls={`panel-${item.key}`} id={`tab-${item.key}`} key={item.key} onClick={() => setTab(item.key)}>{item.label}</button>)}</div>
      <div className="detail-content" role="tabpanel" aria-labelledby={`tab-${tab}`} id={`panel-${tab}`}>
        {tab === 'flow' && <FlowView detail={current} onSelectAnalysis={openAnalysis} />}
        {tab === 'analysis' && (selectedAnalysis ? <>
          <label className="analysis-selector" htmlFor="analysis-record"><span>분석 기록</span>
            <select id="analysis-record" aria-label="분석 기록" value={selectedAnalysis.analysis_id}
              onChange={event => setAnalysisId(event.target.value)}>
              {current.analyses.map(item => <option key={item.analysis_id} value={item.analysis_id}>
                {item.variant === 'masked' ? '마스킹본' : '원본'} · {analysisLabels[item.result.status]} · {shortId(item.analysis_id)}
              </option>)}
            </select>
          </label>
          <AnalysisView record={selectedAnalysis} key={selectedAnalysis.analysis_id} />
        </> : <div className="empty-state"><Icon name="layers" size={25} /><strong>분석 결과가 아직 없습니다</strong><p>분석 결과가 수신되면 원문 근거와 관계를 확인할 수 있습니다.</p></div>)}
        {tab === 'json' && <><div className="json-heading"><p>이 요청에 연결된 API 응답 원문입니다.</p><button className="button small" onClick={download}><Icon name="download" size={16} />JSON 내려받기</button></div><pre className="json-block" tabIndex={0}>{detail.raw}</pre></>}
      </div>
    </>}
  </div></dialog>;
}
