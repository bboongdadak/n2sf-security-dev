import type { AnalysisRecord, ClassificationEvidence, ClassificationReason, SourceSpan } from './types';

export const reasonLabels: Record<ClassificationReason, string> = {
  protective_rule_match: '보호 등급 규칙과 일치',
  explicit_public_approval: '공개 승인 문구와 일치',
  analysis_incomplete: '입력 분석 미완료',
  policy_scope_mismatch: '분석 기관과 정책 적용 기관이 다름',
  no_match: '일치하는 분류 규칙 없음',
};

export const evidenceLabels: Record<ClassificationEvidence['kind'], string> = {
  statement: '추출된 관계·속성',
  raw_pattern: '원문 패턴',
  public_approval: '공개 승인 문구',
};

export const prototypeRuleLabels: Record<string, string> = {
  'internal-system-ip': '내부 정보시스템의 IP 주소',
  'internal-project-budget': '내부 프로젝트의 예산',
  'private-key-header': '비밀키 시작 표식',
};

export function classificationsFor(record: AnalysisRecord) {
  return (record.classifications ?? []).filter(result =>
    result.analysis_id === record.analysis_id && result.input_id === record.result.input.input_id
  );
}

export function validEvidenceRange(inputId: string, span: SourceSpan) {
  return span.input_id === inputId && Number.isSafeInteger(span.start) && Number.isSafeInteger(span.end)
    && span.start >= 0 && span.end > span.start;
}

export function evidenceExcerpt(points: readonly string[], inputId: string, span: SourceSpan) {
  if (!validEvidenceRange(inputId, span) || span.end > points.length) return null;
  return points.slice(span.start, span.end).join('');
}
