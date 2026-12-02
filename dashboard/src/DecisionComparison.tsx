import { Badge } from './App';
import { browserReasons, dateTime, isQwenSource, outcomeKey, outcomes, policyReason, qwenPolicyLabel } from './format';
import type { NoticeFlowStep, RequestDetail } from './types';

export function NoticeFlow({ detail, onOpenRequest }: {
  detail: RequestDetail;
  onOpenRequest: (id: string) => void;
}) {
  const flow = detail.notice_flow;
  if (!flow) return null;
  const currentId = detail.server_decision?.request_id
    ?? detail.browser_observations?.find(item => item.decision_request_id)?.decision_request_id
    ?? detail.request.request_id;
  const steps: [string, NoticeFlowStep][] = [['원문', flow.original], ['차단 안내문', flow.notice]];
  const noticeStopped = (flow.notice.browser_action === 'BLOCK' || flow.notice.browser_action === 'HOLD')
    && ['server_blocked', 'server_held', 'notice_not_allowed'].includes(flow.notice.browser_reason ?? '');
  return <section className="notice-flow" aria-label="원문과 차단 안내문">
    <h3>원문과 차단 안내문</h3>
    {flow.original.browser_action === 'BLOCK' && noticeStopped &&
      <p>확장이 원문을 차단했고 안내문도 보내지 않았습니다.</p>}
    <div className="decision-comparison">{steps.map(([label, step]) =>
      <div key={step.request_id} className="decision-stage">
        <h4>{label}{step.request_id === currentId && <small>현재 요청</small>}</h4>
        <dl>
          <dt>서버 판정</dt><dd>
            {step.server_action ? <Badge action={step.server_action} /> : '기록 미수신'}
            {step.server_reason && <div>{policyReason(step.server_reason)}</div>}
          </dd>
          <dt>확장 처리</dt><dd>
            {step.browser_action ? <Badge action={step.browser_action} /> : '기록 미수신'}
            {step.browser_reason && <div>{browserReasons[step.browser_reason] ?? step.browser_reason}</div>}
          </dd>
          <dt>요청 ID</dt><dd><code>{step.request_id}</code></dd>
        </dl>
        {step.request_id !== currentId && (step.server_action || step.browser_action) && <button className="text-button"
          onClick={() => onOpenRequest(step.request_id)}>{label} 요청 상세 보기</button>}
      </div>)}</div>
  </section>;
}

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
  const proxy = detail.transmission_events?.find(item => item.source === 'web_proxy');
  return <section className="decision-comparison" aria-label={proxy ? '서버 판정과 프록시 처리' : '서버 판정과 확장 처리'}>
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
    {proxy && <div className="decision-stage">
      <h3>프록시 처리</h3>
      <p className="stage-result"><strong>{outcomes[outcomeKey(proxy.outcome)].label}</strong></p>
      <dl>
        <dt>서비스</dt><dd>{request.destination_id}</dd>
        <dt>관측 시각</dt><dd>{dateTime(proxy.observed_at, true)}</dd>
        {proxy.upstream_status != null && <><dt>서버 응답</dt><dd>HTTP {proxy.upstream_status}</dd></>}
      </dl>
    </div>}
    {(!proxy || observations.length > 0) && <div className="decision-stage">
      <h3>크롬 확장 처리</h3>
      {observations.length ? observations.map(observation => <div className="browser-observation" key={observation.observation_id}>
        <p className="stage-result"><Badge action={observation.action} /><span>{browserReasons[observation.reason] ?? observation.reason}</span></p>
        <dl>
          <dt>서비스</dt><dd>{observation.provider ?? '미확인'}</dd>
          <dt>처리 시각</dt><dd>{dateTime(observation.observed_at, true)}</dd>
          <dt>관측 ID</dt><dd><code>{observation.observation_id}</code></dd>
        </dl>
      </div>) : <p className="muted">확장 처리 기록 미수신</p>}
    </div>}
  </section>;
}
