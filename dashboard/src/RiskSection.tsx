import { evidenceExcerpt } from './classification';
import { analysisLabel } from './difc';
import { dateTime, isQwenSource, shortId } from './format';
import { assessmentsFor, checkLabels, conditions, coverageLabels, gapReasons, gradeFor, provisions, recommendationLabel, risks } from './risk';
import type { RiskAssessment, RiskFinding, RiskSource } from './risk';
import type { AnalysisRecord, DecisionRecord, SecurityGrade, ServerDecision } from './types';

function SourceEvidence({ source, record, grade }: { source: RiskSource; record: AnalysisRecord; grade?: SecurityGrade | null }) {
  const { occurrence, extent } = source;
  const input = record.result.input;
  const isCurrent = occurrence.kind === 'current' && occurrence.input_id === input.input_id
    && occurrence.analysis_id === record.analysis_id;
  const points = isCurrent ? Array.from(input.text) : [];
  const excerpt = isCurrent && extent.kind === 'whole' && extent.asset.content_digest === record.text_hash
    ? input.text
    : extent.spans.map(span => evidenceExcerpt(points, input.input_id, span)).filter(Boolean).join(' … ');
  const asset = extent.asset.asset;
  return <li>
    <span>{occurrence.kind === 'current' ? '이번 입력' : '이전 전달 자료'}</span>{' '}
    <code>{asset.identifier} · v{asset.version}</code>{grade && <> · {grade} 등급</>}
    {extent.field_path.length > 0 && <small>{extent.field_path.join(' › ')}</small>}
    {excerpt && <blockquote>{excerpt}</blockquote>}
  </li>;
}

function Finding({ finding, record, assessment }: { finding: RiskFinding; record: AnalysisRecord; assessment: RiskAssessment }) {
  const proof = finding.proof_evidence;
  const changes = { increased: '상승', unchanged: '유지', decreased: '하락', undetermined: '미확인' };
  const exposures = { observed: '관측됨', expected: '예상됨', uncertain: '불확실', excluded: '평가에서 제외' };
  const combinesHistory = proof?.participants.some(source => source.occurrence.kind === 'current')
    && proof.participants.some(source => source.occurrence.kind === 'confirmed');
  const provision = provisions[finding.reason.provision];
  return <div className="risk-finding">
    <strong>{provision?.label ?? finding.reason.provision}</strong>
    {combinesHistory && finding.condition === 'met' && provision && <p>{provision.historyExplanation}</p>}
    <p>{conditions[finding.condition]} · {risks[finding.risk].label} · 수신자 노출 {exposures[finding.exposure]}</p>
    <p>{finding.original_grade && <>기존 {finding.original_grade} 등급 · </>}{recommendationLabel(finding.recommendation, finding.recommended_grade)}</p>
    {finding.policy_rule && <p>기관 정책 규칙 <code>{finding.policy_rule.identifier} · v{finding.policy_rule.version}</code></p>}
    {proof && <>
      <p>결합에 사용한 규칙 <code>{proof.proof.rule_id} · {proof.proof.rule_version}</code></p>
      {proof.participants.length > 0 && <ul className="risk-sources" aria-label="결합에 사용한 자료">
        {proof.participants.map((source, index) => <SourceEvidence source={source} record={record} grade={gradeFor(source, assessment)} key={index} />)}
      </ul>}
    </>}
    {finding.impact_axes.map(axis => <p key={axis.axis}>
      {axis.axis === 'importance' ? '중요도' : '침해 영향'} · {changes[axis.change]}
      {axis.baseline != null && axis.after != null && <> ({axis.baseline} → {axis.after})</>}
    </p>)}
  </div>;
}

function AssessmentCard({ assessment, record, label }: {
  assessment: RiskAssessment; record: AnalysisRecord; label: string;
}) {
  const risk = risks[assessment.risk];
  return <article className="risk-card">
    <header>
      <strong>{label}</strong>
      <span className={`badge ${risk.tone}`}>{risk.label}</span>
    </header>
    <p className="risk-meta">{dateTime(assessment.evaluated_at, true)} 평가 · {coverageLabels[assessment.coverage]}
      {' · '}{assessment.policy?.domain === 'synthetic' ? '합성 시연 정책' : assessment.policy?.domain === 'operational' ? '운영 정책' : '정책 근거 미수신'}
    </p>
    {assessment.findings.map((finding, index) => <Finding key={index} finding={finding} record={record} assessment={assessment} />)}
    {!assessment.findings.length && <div className="risk-finding">
      <p>이 평가에 기록된 개별 위험 근거가 없습니다.</p>
      {assessment.clauses.map(clause => <p key={clause.reason.provision}>
        {provisions[clause.reason.provision]?.label ?? clause.reason.provision} · {conditions[clause.condition]}
      </p>)}
    </div>}
    {assessment.recommendations.length > 0 && <div className="risk-recommendations">
      <strong>대상별 등급 권고</strong>
      {assessment.recommendations.map((item, index) => {
        const asset = item.target.linked_extent?.extent.asset.asset;
        const output = item.target.combined;
        return <p key={index}>
          {asset && <>{asset.identifier} · v{asset.version}</>}
          {output && <>결합 결과 <code title={output.output_id}>{shortId(output.output_id)}</code></>}
          {' · '}{recommendationLabel(item.status, item.recommended_grade)}
        </p>;
      })}
    </div>}
    {assessment.gaps.length > 0 && <div className="risk-gaps">
      <strong>확인하지 못한 근거</strong>
      <ul>{assessment.gaps.map(gap => <li key={gap.gap_id}>
        {checkLabels[gap.check] ?? gap.check} · {gap.required ? '필수 검사' : '추가 검사'} · {gapReasons[gap.reason] ?? <code>{gap.reason}</code>}
      </li>)}</ul>
    </div>}
  </article>;
}

export function RiskSection({ records, decisions, serverSource }: {
  records: AnalysisRecord[];
  decisions: DecisionRecord[];
  serverSource?: ServerDecision['source'];
}) {
  const groups = records.map(record => ({ record, assessments: assessmentsFor(record) }));
  const received = groups.filter(group => group.assessments.length > 0);
  const missing = groups.filter(group => group.assessments.length === 0);
  return <section className="analysis-section risk-section" aria-label="정보 결합 위험 근거">
    <h3>정보 결합 위험 근거</h3>
    {!received.length && <p className="muted">{isQwenSource(serverSource) ? '요청에 연결된 상세 위험 평가 보고서가 없습니다.' : '수신된 위험 평가가 없습니다.'}{' '}
      {serverSource === 'fixture' && '이 요청의 서버 판정은 등록 예문 규칙을 사용했습니다.'}
      {serverSource === 'difc' && '팀 DIFC 판정만으로 결합 위험을 확인할 수 없습니다.'}
    </p>}
    {received.length > 0 && <p className="risk-meta">엔진 평가 수신 · {received.length}/{records.length}개 본문</p>}
    {received.length > 0 && missing.length > 0 && <p className="muted">평가 미수신 · {missing.map(({record}) => analysisLabel(record, decisions)).join(', ')}</p>}
    {received.map(({ record, assessments }) => {
      const label = analysisLabel(record, decisions);
      return <div key={record.analysis_id}>
        <AssessmentCard record={record} assessment={assessments[0]} label={label} />
        {assessments.length > 1 && <details className="risk-history">
          <summary>{label}의 이전 평가 {assessments.length - 1}건 보기</summary>
          {assessments.slice(1).map(item => <AssessmentCard key={item.assessment_id} record={record} assessment={item} label={label} />)}
        </details>}
      </div>;
    })}
  </section>;
}
