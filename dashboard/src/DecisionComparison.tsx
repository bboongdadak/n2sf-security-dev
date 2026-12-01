import { Badge } from './App';
import { browserReasons, dateTime, isQwenSource, policyReason, qwenPolicyLabel } from './format';
import type { RequestDetail } from './types';

export function DecisionComparison({ detail }: { detail: RequestDetail }) {
  const { server_decision: server, request } = detail;
  const reason = server && policyReason(server.reason_code);
  const policyDecision = detail.decisions?.at(-1);
  const legacy = detail.browser_decision;
  const observations = detail.browser_observations?.length ? detail.browser_observations : (legacy ? [{
    observation_id: request.request_id, decision_request_id: null,
    provider: request.destination_id, observed_at: request.created_at,
    reason: legacy.reason, action: legacy.action,
  }] : []);
  const decisionRequestId = server?.request_id ?? observations.find(item => item.decision_request_id)?.decision_request_id;
  return <section className="decision-comparison" aria-label="서버 판정과 확장 처리">
    <div className="decision-stage">
      <h3>서버 판정</h3>
      {server ? <>
        <p className="stage-result"><Badge action={server.action} /><span>{isQwenSource(server.source) ? qwenPolicyLabel(server.source, server.provider ?? request.destination_id)
          : server.source === 'fixture' ? '로컬 시험 서버 · 예문 판정' : server.source === 'difc' ? '팀 DIFC 서버' : '판정 출처 미확인'}</span></p>
        <dl>
          <dt>판정 사유</dt><dd>{reason !== server.reason_code && <>{reason} </>}<code>{server.reason_code}</code></dd>
          <dt>정책</dt><dd>{server.policy_id}</dd>
          <dt>판정 시각</dt><dd>{dateTime(server.created_at, true)}</dd>
        </dl>
      </> : policyDecision ? <><p className="stage-result"><Badge action={policyDecision.action}/><span>정책 판정 기록</span></p><p>{policyReason(policyDecision.reason_code)}</p></> : <p className="muted">{decisionRequestId ? '서버 판정 기록 미수신' : '연결된 서버 판정 기록 없음'}</p>}
      {decisionRequestId && decisionRequestId !== request.request_id && <dl>
        <dt>판정 요청 ID</dt><dd><code>{decisionRequestId}</code></dd>
      </dl>}
    </div>
    <div className="decision-stage">
      <h3>크롬 확장 처리</h3>
      {observations.length ? observations.map(observation => <div className="browser-observation" key={observation.observation_id}>
        <p className="stage-result"><Badge action={observation.action} /><span>{browserReasons[observation.reason] ?? observation.reason}</span></p>
        <dl>
          <dt>서비스</dt><dd>{observation.provider ?? '미확인'}</dd>
          <dt>처리 시각</dt><dd>{dateTime(observation.observed_at, true)}</dd>
          <dt>관측 ID</dt><dd><code>{observation.observation_id}</code></dd>
        </dl>
      </div>) : <p className="muted">확장 처리 기록 미수신</p>}
    </div>
  </section>;
}
