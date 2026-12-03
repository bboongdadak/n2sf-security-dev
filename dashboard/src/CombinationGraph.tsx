import { useId } from 'react';
import { assessmentsFor, provisions, recommendationLabel } from './risk';
import type { RiskSource } from './risk';
import { classificationsFor, validEvidenceRange } from './classification';
import { actions, actionKey, dateTime } from './format';
import type { AnalysisRecord, RequestDetail, SourceSpan } from './types';
import { RiskPathGraph } from './RiskPathGraph';

export type RelatedRequest = (id:string, analysisId:string|null, fromAnalysis:string|null, spans:SourceSpan[])=>void;

function boundSpans(source:RiskSource, input:{input_id:string;text:string}, digest:string) {
  if(source.occurrence.input_id!==input.input_id || source.extent.asset.content_digest!==digest)return [];
  const length=Array.from(input.text).length;
  if(source.extent.kind==='whole')return [{input_id:input.input_id,start:0,end:length}];
  return source.extent.spans.filter(s=>validEvidenceRange(input.input_id,s)&&s.end<=length);
}
export function recordedSpans(record:AnalysisRecord):SourceSpan[] {
  const input=record.result.input;
  const classified=classificationsFor(record).flatMap(c=>c.evidence.flatMap(e=>e.source_spans));
  const sources=assessmentsFor(record).flatMap(assessment=>assessment.findings)
    .filter(f=>f.condition==='met' && ['confirmed','potential'].includes(f.risk))
    .flatMap(f=>f.proof_evidence?.participants??[]);
  return [...classified,...sources.filter(s=>s.occurrence.kind==='current'&&s.occurrence.analysis_id===record.analysis_id)
    .flatMap(s=>boundSpans(s,input,record.text_hash))].filter(s=>validEvidenceRange(input.input_id,s)&&s.end<=Array.from(input.text).length);
}
export function MarkedText({text,spans}:{text:string;spans:SourceSpan[]}) {
  const points=Array.from(text);
  const nodes:React.ReactNode[]=[];
  let end=0;
  for(const span of [...spans].sort((a,b)=>a.start-b.start || b.end-a.end)){
    if(!Number.isSafeInteger(span.start)||!Number.isSafeInteger(span.end)||span.start<0||span.end>points.length||span.end<=Math.max(end,span.start))continue;
    if(span.start>end)nodes.push(points.slice(end,span.start).join(''));
    nodes.push(<mark key={span.end} className="evidence-mark">{points.slice(Math.max(span.start,end),span.end).join('')}</mark>);
    end=span.end;
  }
  nodes.push(points.slice(end).join(''));
  return <>{nodes}</>;
}
export function CombinationGraph({ record, detail, open }: {
  record: AnalysisRecord; detail: RequestDetail; open: RelatedRequest;
}) {
  const graphId = useId();
  const assessments = assessmentsFor(record);
  const input = record.result.input;
  const matchesCurrent = (source: RiskSource) =>
    source.occurrence.kind === 'current' && source.occurrence.analysis_id === record.analysis_id
    && source.occurrence.input_id === input.input_id && source.extent.asset.content_digest === record.text_hash;
  const paths = assessments.flatMap(assessment => assessment.findings.flatMap((finding, index) => {
    const proof = finding.proof_evidence;
    if (!proof || finding.condition !== 'met' || !['confirmed', 'potential'].includes(finding.risk)) return [];
    const historical = proof.participants.filter(source => source.occurrence.kind === 'confirmed');
    const current = proof.participants.filter(matchesCurrent);
    return historical.length && current.length ? [{ assessment, index, finding, historical, current }] : [];
  }));
  if (!paths.length) return null;
  const decision = detail.server_decision ?? detail.decisions.at(-1);
  const decisionLabel = decision ? actions[actionKey(decision.action)].label : undefined;
  return <section className="combination-graph">
    <h3>정보결합 위험</h3>
    <small><mark>강조 구절</mark>은 결합 판단에 쓰인 원문입니다.</small>
    {paths.map(({ assessment, index, finding, historical, current }) => {
      const pathId = `${graphId}-${assessment.assessment_id}-${index}`;
      const recommendation = recommendationLabel(finding.recommendation, finding.recommended_grade);
      const currentSpans = current.flatMap(source => boundSpans(source, input, record.text_hash));
      return <div className="evidence-path min-w-0 grid-cols-1 gap-2" key={pathId}>
        {assessments.length > 1 && <small>평가 {dateTime(assessment.evaluated_at, true)} · {assessment.assessment_id.slice(0, 8)}</small>}
        <RiskPathGraph pathId={pathId} historyCount={historical.length} recommendation={recommendation} decision={decisionLabel} />
        <div className="past-inputs">{historical.map((source, i) => {
          const id = `${pathId}-history-${i}`;
          const previous = detail.history_sources?.[source.occurrence.event_id];
          if (!previous || previous.analysis_id !== source.occurrence.analysis_id
            || previous.input_id !== source.occurrence.input_id || previous.text_hash !== source.extent.asset.content_digest) {
            return <div className="proof-node" key={id} id={id} tabIndex={0}>과거 근거 {i + 1} · 원문 연결 미확인</div>;
          }
          const spans = boundSpans(source, { input_id: previous.input_id, text: previous.text }, previous.text_hash);
          return <div className="proof-node" key={id} id={id} tabIndex={0}>
            <header>과거 근거 {i + 1} · {actions[actionKey(previous.action)].label}<time>{dateTime(previous.observed_at, true)}</time></header>
            <p><MarkedText text={previous.text} spans={spans} /></p>
            <button className="text-button" onClick={() => open(previous.request_id, previous.analysis_id, record.analysis_id, spans)}>
              이 요청 기록 열기
            </button>
          </div>;
        })}</div>
        <div className="proof-node" id={`${pathId}-current`} tabIndex={0}>
          <header>이번 요청</header><p><MarkedText text={input.text} spans={currentSpans} /></p>
        </div>
        <div className="proof-result" id={`${pathId}-finding`} tabIndex={0}>
          <strong>{recommendation}</strong>
          <p>{provisions[finding.reason.provision]?.historyExplanation ?? finding.reason.provision}</p>
        </div>
        <div className="proof-node" id={`${pathId}-decision`} tabIndex={0}>
          {decisionLabel ? `이 요청의 정책 판정 · ${decisionLabel}` : '판정 미수신'}
        </div>
      </div>;
    })}
  </section>;
}
