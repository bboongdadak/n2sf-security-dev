import type { AnalysisRecord, SecurityGrade, SourceSpan } from './types';

type RiskStatus = 'confirmed' | 'potential' | 'none_in_scope' | 'unevaluated';
type Coverage = 'complete' | 'partial' | 'failed';
type Condition = 'met' | 'not_met' | 'undetermined' | 'not_applicable';
type Recommendation = 'recommend' | 'no_uplift' | 'review_required';
type Occurrence = {
  kind: 'current' | 'confirmed'; input_id: string; analysis_id: string | null; event_id: string; operation_id: string;
};
type Version = { identifier: string; version: number };

export interface RiskSource {
  occurrence: Occurrence;
  extent: {
    asset: { asset: Version; content_digest: string };
    kind: 'whole' | 'field' | 'claim' | 'span';
    content_digest: string;
    field_path: string[];
    statement_id: string | null;
    spans: SourceSpan[];
  };
}

interface RecommendationTarget {
  linked_extent: RiskSource | null;
  combined: { output_id: string } | null;
}

export interface RiskFinding {
  reason: { provision: string };
  condition: Condition;
  risk: RiskStatus;
  recommendation: Recommendation;
  recommended_grade: SecurityGrade | null;
  original_grade: SecurityGrade | null;
  exposure: 'observed' | 'expected' | 'uncertain' | 'excluded';
  policy_rule: Version | null;
  proof_evidence: {
    proof: { rule_id: string; rule_version: string };
    participants: RiskSource[];
  } | null;
  impact_axes: {
    axis: 'importance' | 'breach_impact';
    change: 'increased' | 'unchanged' | 'decreased' | 'undetermined';
    baseline: number | null;
    after: number | null;
  }[];
}

export interface RiskAssessment {
  assessment_id: string;
  evaluated_at: string;
  risk: RiskStatus;
  coverage: Coverage;
  policy: { domain: 'synthetic' | 'operational' } | null;
  binding: { current: Occurrence; current_digest: string };
  findings: RiskFinding[];
  classifications: { binding: RiskSource; status: string; grade: SecurityGrade | null }[];
  clauses: { reason: { provision: string }; condition: Condition }[];
  gaps: { gap_id: string; check: string; reason: string; required: boolean }[];
  recommendations: {
    target: RecommendationTarget;
    status: Recommendation;
    recommended_grade: SecurityGrade | null;
  }[];
}

export function gradeFor(source: RiskSource, assessment: RiskAssessment) {
  const { extent, occurrence } = source;
  const check = assessment.classifications.find(({ binding, status }) => {
    const compare = binding.extent;
    return status === 'verified' && binding.occurrence.event_id === occurrence.event_id
      && binding.occurrence.operation_id === occurrence.operation_id && binding.occurrence.kind === occurrence.kind
      && binding.occurrence.input_id === occurrence.input_id && binding.occurrence.analysis_id === occurrence.analysis_id
      && compare.asset.asset.identifier === extent.asset.asset.identifier && compare.asset.asset.version === extent.asset.asset.version
      && compare.asset.content_digest === extent.asset.content_digest && compare.kind === extent.kind
      && compare.content_digest === extent.content_digest && compare.statement_id === extent.statement_id
      && compare.field_path.length === extent.field_path.length && compare.field_path.every((field, i) => field === extent.field_path[i])
      && compare.spans.length === extent.spans.length && compare.spans.every((span, i) =>
        span.input_id === extent.spans[i].input_id && span.start === extent.spans[i].start && span.end === extent.spans[i].end);
  });
  return check?.grade;
}

export function assessmentsFor(record: AnalysisRecord) {
  return (record.risk_assessments ?? []).filter(({ binding }) =>
    binding.current.kind === 'current' && binding.current.analysis_id === record.analysis_id
    && binding.current.input_id === record.result.input.input_id
  );
}

export const risks: Record<RiskStatus, { label: string; tone: string }> = {
  confirmed: { label: '결합 위험 확인', tone: 'red' },
  potential: { label: '잠재적 결합 위험', tone: 'amber' },
  none_in_scope: { label: '평가 범위 내 위험 미발견', tone: 'neutral' },
  unevaluated: { label: '위험 판단 유보', tone: 'amber' },
};

export const coverageLabels: Record<Coverage, string> = {
  complete: '필수 검사 완료', partial: '일부 검사 미완료', failed: '검사 실패',
};
export const conditions: Record<Condition, string> = {
  met: '조건 충족', not_met: '조건 미충족', undetermined: '충족 여부 미확인', not_applicable: '적용 대상 아님',
};
export const provisions: Record<string, { label: string; historyExplanation: string }> = {
  'basic-guideline-2026-05-01:39-2(4)(1)': {
    label: '상위 등급 정보와의 연계 · 제39조의2 제4항 제1호',
    historyExplanation: '이번 입력과 이전 전달 자료를 함께 보면 상위 등급 정보와의 관계를 알 수 있습니다.',
  },
  'basic-guideline-2026-05-01:39-2(4)(2)': {
    label: '동일 등급 정보 결합에 따른 영향 상승 · 제39조의2 제4항 제2호',
    historyExplanation: '같은 등급의 이번 입력과 이전 전달 자료를 결합하면 정보의 중요도나 침해 시 영향이 커집니다.',
  },
};
export function recommendationLabel(status: Recommendation, grade: SecurityGrade | null) {
  if (status === 'recommend') return grade ? `${grade} 등급으로 상향 권고` : '등급 상향 권고';
  return status === 'no_uplift' ? '등급 상향 권고 없음' : '등급 검토 필요';
}
export const checkLabels: Record<string, string> = {
  issuance: '증빙 발급', policy: '정책', scope: '적용 범위', history: '전송 이력', identity: '개체 식별',
  visibility: '수신자 접근', counterevidence: '반대 근거', time: '시점', classification: '분류',
  impact: '결합 영향', semantic_discovery: '의미 추론', metrics: '측정',
};
export const gapReasons: Record<string, string> = {
  call_limit: '모델 호출 한도에 도달했습니다.',
  'inference-history-or-graph-incomplete': '전송 이력 또는 관계 그래프의 일부를 확인하지 못했습니다.',
  'inference-identity-incomplete': '자료에 등장하는 개체가 같은지 확인하지 못했습니다.',
  'recipient-join-or-availability-unverified': '수신자가 자료에 접근하거나 결합할 수 있는지 확인하지 못했습니다.',
  'target-criterion-evidence-unavailable': '상향 권고 기준을 적용할 증빙이 부족합니다.',
  'proof-not-independently-confirmed': '결합 추론의 근거를 독립적으로 확인하지 못했습니다.',
};
