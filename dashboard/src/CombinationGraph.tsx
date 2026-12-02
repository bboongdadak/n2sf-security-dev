import { assessmentsFor, provisions, recommendationLabel } from './risk';
import type { RiskSource } from './risk';
import { classificationsFor, validEvidenceRange } from './classification';
import { actions, actionKey, dateTime } from './format';
import type { AnalysisRecord, RequestDetail, SourceSpan } from './types';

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
  const latest=assessmentsFor(record)[0];
  const sources=latest?.findings
    .filter(f=>f.condition==='met' && ['confirmed','potential'].includes(f.risk))
    .flatMap(f=>f.proof_evidence?.participants??[])??[];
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
export function CombinationGraph({record,detail,open}:{record:AnalysisRecord;detail:RequestDetail;open:RelatedRequest}) {
  const assessment=assessmentsFor(record)[0];
  if(!assessment)return null;
  const findings=assessment.findings.filter(f=>f.condition==='met' && ['confirmed','potential'].includes(f.risk) &&
    f.proof_evidence?.participants.some(s=>s.occurrence.kind==='confirmed') &&
    f.proof_evidence.participants.some(s=>s.occurrence.kind==='current'));
  if(!findings.length)return null;
  return <section className="combination-graph"><h3>정보결합 위험</h3><small><mark>강조 구절</mark>은 결합 판단에 쓰인 원문입니다.</small>
    {findings.map((f,i)=>{
      const sources=f.proof_evidence!.participants;
      const historical=sources.filter(s=>s.occurrence.kind==='confirmed');
      const input=record.result.input;
      const current=sources.filter(s=>s.occurrence.kind==='current'&&s.occurrence.analysis_id===record.analysis_id).flatMap(s=>boundSpans(s,input,record.text_hash));
      const decision=detail.server_decision??detail.decisions.at(-1);
      return <div className="evidence-path" key={i}><div className="past-inputs">{historical.map((s,j)=>{
        const previous=detail.history_sources?.[s.occurrence.event_id];
        if(!previous || previous.analysis_id!==s.occurrence.analysis_id || previous.input_id!==s.occurrence.input_id || previous.text_hash!==s.extent.asset.content_digest)return <div className="proof-node" key={j}>과거 전달 자료 · 원문 연결 미확인</div>;
        const spans=boundSpans(s,{input_id:previous.input_id,text:previous.text},previous.text_hash);
        return <div className="proof-node" key={j}><header>과거 요청 · {actions[actionKey(previous.action)].label}<time>{dateTime(previous.observed_at,true)}</time></header><p><MarkedText text={previous.text} spans={spans}/></p><button className="text-button" onClick={()=>open(previous.request_id,previous.analysis_id,record.analysis_id,spans)}>이 요청 기록 열기</button></div>;
      })}</div><span className="down-join" aria-hidden="true">↓</span><div className="proof-node"><header>이번 요청</header><p><MarkedText text={input.text} spans={current}/></p></div>
      <span className="down-join" aria-hidden="true">↓</span><div className="proof-result"><strong>{recommendationLabel(f.recommendation,f.recommended_grade)}</strong> · {decision?actions[actionKey(decision.action)].label:'판정 미수신'}<p>{provisions[f.reason.provision]?.historyExplanation??f.reason.provision}</p></div></div>;
    })}</section>;
}
