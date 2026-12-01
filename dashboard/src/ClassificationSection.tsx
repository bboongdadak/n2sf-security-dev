import { classificationsFor, evidenceExcerpt, evidenceLabels, reasonLabels } from './classification';
import type { AnalysisRecord } from './types';

export function ClassificationSection({ record }: { record: AnalysisRecord }) {
  const results = classificationsFor(record);
  const input = record.result.input;
  const points = Array.from(input.text);

  return <section className="analysis-section classification-section" aria-label="보안등급 분류">
    <h3>보안등급 분류</h3>
    {!results.length && <p className="muted">이 분석에 수신된 분류 결과가 없습니다.</p>}
    {results.map(result => (
      <article className="classification-card" key={`${result.policy_id}/${result.policy_version}`}>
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
              <strong>{evidenceLabels[item.kind]} · {item.grade}</strong>
              <span>규칙 <code>{item.rule_id}</code></span>
              {item.source_spans.map((span, spanIndex) => {
                const excerpt = evidenceExcerpt(points, input.input_id, span);
                return excerpt === null
                  ? <p key={spanIndex}>원문 근거를 확인할 수 없습니다.</p>
                  : <blockquote key={spanIndex}>{excerpt}</blockquote>;
              })}
            </li>
          ))}
        </ul>}
      </article>
    ))}
  </section>;
}
