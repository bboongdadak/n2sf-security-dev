import { classificationsFor, evidenceExcerpt, evidenceLabels, prototypeRuleLabels, reasonLabels, validEvidenceRange } from './classification';
import type { AnalysisRecord, ClassificationResult } from './types';

export function ClassificationSection({ record }: { record: AnalysisRecord }) {
  const results = classificationsFor(record);
  const input = record.result.input;
  const points = Array.from(input.text);

  return <section className="analysis-section classification-section" aria-label="보안등급 분류">
    <h3>보안등급 분류</h3>
    {!results.length && <p className="muted">이 분석에 수신된 분류 결과가 없습니다.</p>}
    {results.map(result => (
      <ClassificationCard key={`${result.policy_id}/${result.policy_version}`} result={result} points={points} />
    ))}
  </section>;
}

export function ClassificationCard({ result, points, predicates, bodyLabel = '원문' }: {
  result: ClassificationResult;
  points?: string[];
  predicates?: Record<string, string>;
  bodyLabel?: string;
}) {
  const prototype = result.policy_id === 'n2sf-classification-prototype' && result.policy_version === '0.1.0';
  return <article className="classification-card">
    <header>
      <strong>권고 등급 {result.recommended_grade ?? '미결정'}</strong>
      <span className={`badge ${result.review_required ? 'amber' : 'neutral'}`}>
        {result.review_required ? '검토 필요' : '검토 불필요'}
      </span>
    </header>
    <dl>
      <dt>분류 정책</dt>
      <dd><code>{result.policy_id}</code> · {result.policy_version}</dd>
      <dt>분류 사유</dt>
      <dd>{result.reason_codes.map(code => reasonLabels[code] ?? code).join(' · ')}</dd>
    </dl>
    {result.evidence.length > 0 && <ul className="classification-evidence" aria-label="분류 근거">
      {result.evidence.map((item, index) => (
        <li key={index}>
          <strong>{(prototype && prototypeRuleLabels[item.rule_id]) || evidenceLabels[item.kind]} · {item.grade}</strong>
          <span>{evidenceLabels[item.kind]} 규칙 <code>{item.rule_id}</code></span>
          {item.statement_id && predicates?.[item.statement_id] && <span>추출된 관계 <code>{predicates[item.statement_id]}</code></span>}
          {item.source_spans.map((span, spanIndex) => {
            if (!points) {
              const label = validEvidenceRange(result.input_id, span)
                ? `${bodyLabel} ${span.start + 1}~${span.end}번째 글자` : `${bodyLabel} 위치 미확인`;
              return <span key={spanIndex}>{label}</span>;
            }
            const excerpt = evidenceExcerpt(points, result.input_id, span);
            return excerpt === null
              ? <p key={spanIndex}>원문 근거를 확인할 수 없습니다.</p>
              : <blockquote key={spanIndex}>{excerpt}</blockquote>;
          })}
        </li>
      ))}
    </ul>}
  </article>;
}
