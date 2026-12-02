import { Fragment } from 'react';
import { ClassificationCard } from './ClassificationSection';
import { analysisLabels, dateTime, serviceName } from './format';
import type { RequestDetail, QwenAnalysisStage } from './types';

const failureReasons: Record<string, string> = {
  model_warming: '로컬 GPU에 Qwen 모델을 불러오고 있습니다. 준비 후 다시 보내세요.',
  model_unavailable: '이 PC의 Qwen 서버에 연결할 수 없습니다.',
  model_not_installed: '이 PC에 지정된 Qwen 모델이 설치되어 있지 않습니다.',
  model_version_mismatch: '로컬 Ollama 서버 버전이 분석기에서 요구하는 버전과 일치하지 않습니다.',
  invalid_model_response: 'Qwen 응답에서 분석 결과를 읽을 수 없습니다.',
  analysis_timeout: 'Qwen 분석 대기 시간이 초과되었습니다.',
  analysis_busy: '로컬 분석 대기열이 가득 찼습니다.',
  analysis_interrupted: '결과를 기록하기 전에 로컬 분석이 중단되었습니다.',
  analysis_failed: '로컬 분석 중 오류가 발생했습니다.',
  unsupported_input: '이 입력은 로컬 분석기가 처리할 수 없습니다.',
};

function AnalysisStage({ analysis, bodyLabel }: { analysis: QwenAnalysisStage; bodyLabel?: string }) {
  const result = analysis.classification;
  return <>
    <p className="risk-meta">모델 <code>{analysis.model}</code>
      {analysis.analyzer_version && <> · 분석기 {analysis.analyzer_version}</>}
      {' · '}{dateTime(analysis.updated_at, true)}</p>
    {analysis.status === 'pending' && <p className="muted" role="status">Qwen 분석 대기 중</p>}
    {analysis.status === 'failed' && <p className="muted" role="status"><strong>분석 실패</strong>
      {' · '}{failureReasons[analysis.error_code ?? ''] ?? '분석 결과를 확인할 수 없습니다.'}</p>}
    {analysis.status === 'completed' && (result ? <>
      <p className="risk-meta">팀 분석기 · {analysisLabels[result.analysis_status]}
        {result.policy_id === 'n2sf-classification-prototype' && ' · 팀 프로토타입 분류 정책'}</p>
      <ClassificationCard result={result} predicates={analysis.predicates} bodyLabel={bodyLabel} />
    </> : <p className="muted">분류 결과 미수신</p>)}
  </>;
}

export function QwenAnalysisSection({ detail }: { detail: RequestDetail }) {
  const analysis = detail.qwen_analysis ?? detail.gemini_analysis;
  if (!analysis) return null;
  const service = detail.qwen_analysis
    ? serviceName(detail.server_decision?.provider ?? detail.request.destination_id) : 'Gemini';
  const review = analysis.combination_review;
  return <section className="analysis-section classification-section" aria-label={service + ' 입력 분석'}>
    <h3>{service} 입력의 Qwen 분석 · C/S/O 분류</h3>
    {typeof analysis.processing_ms === 'number' && <p className="risk-meta">서버 판정 시간 {(analysis.processing_ms / 1000).toFixed(1)}초</p>}
    {(review || analysis.replacement_analysis) && <h4>원문 분석</h4>}
    <AnalysisStage analysis={analysis} />
    {review && <article className="classification-card">
      <h4>정보 결합 검토</h4>
      <dl>{review.reviewed_original_grade && <><dt>후속 검사에서 확인한 원문 등급</dt><dd>{review.reviewed_original_grade}</dd></>}
        <dt>원문 결합 후 등급</dt><dd>{review.effective_grade ?? '미확인'}</dd>
        {review.mask_spans.map(([start, end], index) =>
          Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 0 && end > start
          && <Fragment key={index}><dt>검토한 마스킹 구간</dt><dd>원문 {start + 1}~{end}번째 글자</dd></Fragment>)}
        {review.replacement_effective_grade && <><dt>마스킹본 결합 후 등급</dt><dd>{review.replacement_effective_grade}</dd></>}
        {review.risk_analysis_ids.length > 0 && <><dt>연결된 분석 ID</dt><dd>{review.risk_analysis_ids.map(id => <code key={id}>{id} </code>)}</dd></>}
      </dl>
    </article>}
    {analysis.replacement_analysis && <>
      <h4>마스킹본 Qwen 재검사</h4>
      <AnalysisStage analysis={analysis.replacement_analysis} bodyLabel="마스킹본" />
    </>}
  </section>;
}
