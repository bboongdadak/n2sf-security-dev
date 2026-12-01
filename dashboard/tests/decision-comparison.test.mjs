import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

let server;
let DecisionComparison;
let RequestTable;
let FlowView;
let RiskSection;

before(async () => {
  server = await createServer({
    configFile: false,
    server: { middlewareMode: true, hmr: false, watch: null, ws: false },
    optimizeDeps: { noDiscovery: true, include: [] },
  });
  ({ DecisionComparison } = await server.ssrLoadModule('/src/DecisionComparison.tsx'));
  ({ RequestTable } = await server.ssrLoadModule('/src/App.tsx'));
  ({ FlowView } = await server.ssrLoadModule('/src/DetailDialog.tsx'));
  ({ RiskSection } = await server.ssrLoadModule('/src/RiskSection.tsx'));
});
after(() => server?.close());

const request = { request_id: 'request-1', created_at: '2026-12-02T00:00:00Z', destination_id: 'gemini' };

const riskInput = { input_id: 'text-1', text: '📄가람 일정', context: { received_at: request.created_at } };
const riskRecord = { analysis_id: 'analysis-1', text_hash: 'digest-1', variant: 'original',
  result: { input: riskInput, status: 'success' } };
const occurrence = { input_id: riskInput.input_id, analysis_id: riskRecord.analysis_id, kind: 'current',
  operation_id: 'attempt-1', event_id: 'event-1' };
const asset = { asset: { identifier: '프로젝트 일정', version: 2 }, content_digest: riskRecord.text_hash };
const source = { occurrence, extent: { kind: 'span', asset, content_digest: 'excerpt-1', statement_id: null,
  field_path: [], spans: [{ input_id: riskInput.input_id, start: 1, end: 3 }] } };
const earlier = { occurrence: { ...occurrence, kind: 'confirmed', event_id: 'event-0' },
  extent: { ...source.extent, asset: { ...asset, asset: { identifier: '조직도', version: 1 } } } };
const provision = 'basic-guideline-2026-05-01:39-2(4)(1)';
const assessment = {
  assessment_id: 'risk-1', evaluated_at: request.created_at, policy: { domain: 'synthetic' },
  binding: { current: occurrence, current_digest: 'digest-of-bound-pending-exposure' }, coverage: 'partial', risk: 'confirmed',
  findings: [{ reason: { provision }, condition: 'met', risk: 'confirmed', exposure: 'expected', original_grade: 'O',
    recommendation: 'recommend', recommended_grade: 'S', policy_rule: { identifier: '일정 연결', version: 2 },
    proof_evidence: { proof: { rule_id: 'link_schedule', rule_version: '1' }, participants: [earlier, source] }, impact_axes: [] }],
  classifications: [{ binding: source, status: 'verified', grade: 'O' }, { binding: earlier, status: 'verified', grade: 'S' }],
  clauses: [], recommendations: [{ target: { linked_extent: source }, status: 'review_required', recommended_grade: null }],
  gaps: [{ gap_id: 'gap-1', check: 'history', reason: 'history-incomplete', required: true }],
};
const renderRisk = records => renderToStaticMarkup(createElement(RiskSection, { records, decisions: [] }));

test('opening a request exposes the source of the risk, projected exposure and any simultaneous evidence gap', () => {
  const html = renderToStaticMarkup(createElement(FlowView, {
    detail: { request, analyses: [{ ...riskRecord, risk_assessments: [assessment] }], decisions: [],
      transmission_events: [], exposure: { confirmed: 0, uncertain: 0, issues: [] } },
    onSelectAnalysis() {},
  }));
  for (const label of ['정보 결합 위험 근거', '결합 위험 확인', '수신자 노출 예상됨', '합성 시연 정책',
    '제39조의2 제4항 제1호', 'S 등급으로 상향 권고', '등급 검토 필요', '일정 연결', 'link_schedule',
    '이전 전달 자료', '조직도', 'S 등급', '이번 입력', '프로젝트 일정', 'O 등급', '확인하지 못한 근거', 'history-incomplete']) {
    assert.ok(html.includes(label), label);
  }
  assert.equal(html.match(/<blockquote>가람<\/blockquote>/g)?.length, 1);
  assert.doesNotMatch(html, /수신자 노출 관측됨/);
});

test('different versions and missing reports cannot borrow risk or verified grades; past evaluations stay available', () => {
  for (const overrides of [{ analysis_id: 'other' }, { result: { input: { input_id: 'other' } } }]) {
    const html = renderRisk([{ ...riskRecord, ...overrides, risk_assessments: [assessment] }]);
    assert.match(html, /수신된 위험 평가가 없습니다/);
    assert.doesNotMatch(html, /결합 위험 확인|위험 미발견/);
  }
  assert.match(renderRisk([riskRecord]), /수신된 위험 평가가 없습니다/);
  const unavailable = { ...assessment, assessment_id: 'prior', policy: null, risk: 'unevaluated', findings: [],
    clauses: [{ reason: { provision }, condition: 'undetermined' }], recommendations: [] };
  const noGrade = { ...assessment, classifications: [{ binding: { ...source, extent: {
    ...source.extent, spans: [{ input_id: riskInput.input_id, start: 0, end: 1 }],
  } }, status: 'verified', grade: 'C' }] };
  const html = renderRisk([{ ...riskRecord, risk_assessments: [noGrade, unavailable] }]);
  assert.match(html, /이전 평가 1건 보기.*위험 판단 유보.*개별 위험 근거가 없습니다.*충족 여부 미확인/);
  assert.doesNotMatch(html, /C 등급/);
});
const decision = { ...request, source: 'fixture', action: 'MASK', reason_code: 'mask_shared_code', policy_id: 'demo-policy' };
const observation = {
  observation_id: 'observation-1', decision_request_id: request.request_id,
  provider: 'gemini', observed_at: request.created_at, action: 'HOLD', reason: 'draft_changed',
};
const compare = details => renderToStaticMarkup(createElement(DecisionComparison, { detail: { request, ...details } }));

test('a server mask and an interrupted browser action retain their independent sources', () => {
  const html = compare({ server_decision: decision, browser_observations: [observation] });
  for (const label of ['서버 판정', '마스킹', '로컬 시험 서버', 'demo-policy', 'mask_shared_code',
    '크롬 확장 처리', '보류', '초안 변경으로 전송 중단', 'observation-1']) {
    assert.ok(html.includes(label), label);
  }
  assert.doesNotMatch(html, /전송 완료|외부 수신 확인/);

  const table = renderToStaticMarkup(createElement(RequestTable, {
    rows: [{ ...decision, browser_action: observation.action, browser_reason: observation.reason, transmission_status: 'BROWSER_ONLY' }],
    open: () => {},
  }));
  assert.match(table, /서버 판정.*확장 처리.*전송 결과/);
  assert.match(table, /마스킹.*보류.*초안 변경으로 전송 중단.*외부 수신 미확인/);
});

test('a pending stage stays missing, including legacy standalone browser observations', () => {
  const serverOnly = compare({ server_decision: { ...decision, source: 'difc' }, browser_observations: [] });
  assert.match(serverOnly, /DIFC 서버/);
  assert.match(serverOnly, /확장 처리 기록 미수신/);
  const browserOnly = compare({
    request: { ...request, request_id: observation.observation_id },
    server_decision: null, browser_observations: [observation],
  });
  assert.match(browserOnly, /서버 판정 기록 미수신/);
  assert.match(browserOnly, /판정 요청 ID.*request-1/);
  const legacy = compare({ browser_decision: { action: 'MASK', reason: 'shared_code' }, browser_observations: [] });
  assert.match(legacy, /연결된 서버 판정 기록 없음/);
  assert.match(legacy, /크롬 확장 처리.*공유 코드 마스킹 규칙/);
  assert.doesNotMatch(legacy, /DIFC 서버|로컬 시험 서버/);
  const difcRow = renderToStaticMarkup(createElement(RequestTable, {
    rows: [{ ...decision, source: 'difc', action: 'BLOCK', destination_id: 'unrecognized', browser_provider: 'gemini.google.com' }],
    open: () => {},
  }));
  assert.match(difcRow, /gemini\.google\.com/);
  assert.doesNotMatch(difcRow, /unrecognized/);
});

test('each observation remains visible under its own ID', () => {
  const html = compare({ server_decision: decision, browser_observations: [
    observation, { ...observation, observation_id: 'observation-2', reason: 'composer_interrupted' },
  ] });
  assert.match(html, /초안 변경으로 전송 중단.*observation-1.*입력창 검사 중단.*observation-2/);
  assert.doesNotMatch(html, /사용자 취소/);
});

test('Gemini enforcement shows the actual egress reason and distinguishes historical fixture receipts', () => {
  for (const [reason, action, label] of [
    ['qwen_public_approved', 'ALLOW', 'O 등급 공개 승인'],
    ['qwen_sensitive_blocked', 'BLOCK', 'S 등급 근거'],
    ['qwen_confidential', 'BLOCK', 'C 등급 근거'],
    ['qwen_classification_unresolved', 'HOLD', '전송할 근거를 확인할 수 없습니다'],
    ['qwen_combination_unverified', 'HOLD', '전송 권한과 결합 후 등급'],
  ]) {
    const receipt = { ...decision, source: 'gemini_qwen', action, reason_code: reason, policy_id: 'gemini-qwen-egress-v1' };
    const html = compare({ server_decision: receipt });
    assert.ok(html.includes(label));
    assert.match(html, /Gemini · Qwen 전송 정책/);
    assert.doesNotMatch(html, /예문 판정|팀 DIFC 서버/);
    const table = renderToStaticMarkup(createElement(RequestTable, { rows: [receipt], open() {} }));
    assert.match(table, /Gemini · Qwen 전송 정책/);
  }
});

test('Gemini shows the original and replacement assessments next to the actual masking evidence', () => {
  const stage = { status: 'completed', model: 'qwen3:1.7b', updated_at: request.created_at,
    analyzer_version: '1.4', error_code: null, predicates: {}, classification: {
      input_id: 'original', analysis_id: 'original-analysis', policy_id: 'local-policy', policy_version: '1',
      analysis_status: 'success', recommended_grade: 'O', reason_codes: ['explicit_public_approval'],
      review_required: false, evidence: [],
    } };
  const html = renderToStaticMarkup(createElement(FlowView, { onSelectAnalysis() {}, detail: {
    request, analyses: [], decisions: [], transmission_events: [], exposure: { confirmed: 0, uncertain: 0, issues: [] },
    server_decision: { ...decision, source: 'gemini_qwen', action: 'MASK', reason_code: 'qwen_combination_masked' },
    gemini_analysis: { ...stage, combination_review: { effective_grade: 'S', replacement_effective_grade: 'O',
      risk_analysis_ids: ['linked-id'], mask_spans: [[1, 5]] },
      replacement_analysis: { ...stage, classification: { ...stage.classification, input_id: 'replacement',
        recommended_grade: null, reason_codes: ['no_match'], review_required: true } } },
  } }));
  assert.match(html, /원문 분석.*권고 등급 O.*정보 결합 검토.*원문 결합 후 등급.*S.*원문 2~5번째 글자.*마스킹본 결합 후 등급.*O.*linked-id.*마스킹본 Qwen 재검사.*권고 등급 미결정/);
});

test('Qwen receipts and their assessments use the service recorded on the request', () => {
  for (const [domain, name] of [['chatgpt.com', 'ChatGPT'], ['claude.ai', 'Claude'], ['gemini.google.com', 'Gemini']]) {
    const receipt = { ...decision, source: 'browser_qwen', provider: domain, action: 'BLOCK',
      reason_code: 'qwen_sensitive_blocked', policy_id: 'browser-qwen-egress-v1' };
    const detail = { request: { ...request, destination_id: domain }, server_decision: receipt,
      qwen_analysis: { status: 'completed', model: 'qwen3', processing_ms: 2400, updated_at: request.created_at },
      analyses: [], decisions: [], transmission_events: [], exposure: { confirmed: 0, uncertain: 0, issues: [] } };
    const table = renderToStaticMarkup(createElement(RequestTable, {rows: [{...receipt, destination_id: domain}], open() {}}));
    const flow = renderToStaticMarkup(createElement(FlowView, {detail, onSelectAnalysis() {}}));
    assert.ok(table.includes(name + ' · Qwen 전송 정책'));
    assert.ok(flow.includes(name + ' · Qwen 전송 정책'));
    assert.ok(flow.includes(name + ' 입력의 Qwen 분석'));
    assert.match(flow, /서버 판정 시간 2\.4초/);
    if (name !== 'Gemini') assert.doesNotMatch(flow, /Gemini/);
  }
});

test('a Gemini browser observation, fixture verdict and team risk each require their own receipt', () => {
  const gemini = 'gemini.google.com';
  const render = (server_decision, analyses = []) => renderToStaticMarkup(createElement(FlowView, {
    detail: { request: { ...request, destination_id: gemini }, server_decision,
      browser_observations: [{ ...observation, provider: gemini }], analyses, decisions: [],
      transmission_events: [], exposure: { confirmed: 0, uncertain: 0, issues: [] } },
    onSelectAnalysis() {},
  }));
  const observed = render(null);
  assert.match(observed, /서버 판정 기록 미수신.*초안 변경으로 전송 중단.*수신된 위험 평가가 없습니다/);
  assert.doesNotMatch(observed, /예문 판정|팀 DIFC 서버|엔진 평가 수신/);
  const fixture = render({ ...decision, provider: gemini, reason_code: 'fixture_masked' });
  assert.match(fixture, /로컬 시험 서버 · 예문 판정.*등록 예문 규칙/);
  assert.doesNotMatch(fixture, /엔진 평가 수신|운영 정책/);
  const difc = { ...decision, provider: gemini, source: 'difc', reason_code: 'replacement_approved' };
  assert.match(render(difc), /팀 DIFC 서버.*수신된 위험 평가가 없습니다/);
  const received = render(difc, [
    { ...riskRecord, risk_assessments: [{ ...assessment, policy: { domain: 'operational' } }] },
    { ...riskRecord, variant: 'masked', analysis_id: 'second', risk_assessments: [assessment] },
  ]);
  assert.match(received, /엔진 평가 수신 · 1\/2개 본문.*평가 미수신 · 마스킹본.*운영 정책/);
  assert.doesNotMatch(received, /합성 시연 정책/);
});

const versions = [1, 2, 3, 4].map(version => ({
  body_version: version, analysis_id: `evid-v${version}`,
  original_grade: 'O', effective_grade: version === 4 ? 'O' : 'S',
}));

test('Gemini classification explains the prompt even when fixture policy holds transmission', () => {
  const analysis = {
    model: 'qwen3:4b', updated_at: request.created_at, analyzer_version: '1.4',
    predicates: { r1: 'ip_address' },
  };
  const classification = {
    input_id: 'input-1', analysis_id: 'analysis-1', policy_id: 'n2sf-classification-prototype',
    policy_version: '0.1.0', analysis_status: 'success', recommended_grade: 'S', review_required: false,
    reason_codes: ['protective_rule_match'], evidence: [{
      kind: 'statement', grade: 'S', rule_id: 'internal-system-ip', statement_id: 'r1',
      source_spans: [{ input_id: 'input-1', start: 2, end: 8 }, { input_id: 'other', start: 5, end: 9 }],
    }],
  };
  const render = job => renderToStaticMarkup(createElement(FlowView, {
    detail: { request, server_decision: { ...decision, action: 'HOLD' },
      analyses: [], decisions: [], transmission_events: [], exposure: { confirmed: 0, uncertain: 0, issues: [] },
      gemini_analysis: { ...analysis, ...job } },
    onSelectAnalysis() {},
  }));
  const completed = render({ status: 'completed', classification });
  assert.match(completed, /보류.*예문 판정.*Gemini 입력의 Qwen 분석.*팀 프로토타입 분류 정책.*권고 등급 S/);
  assert.match(completed, /보호 등급 규칙과 일치.*내부 정보시스템의 IP 주소.*internal-system-ip.*ip_address.*원문 3~8번째 글자.*원문 위치 미확인/);
  assert.doesNotMatch(completed, /원문 6~9번째 글자|결합 위험 확인/);
  const undecided = render({ status: 'completed', classification: { ...classification, recommended_grade: null,
    analysis_status: 'partial', review_required: true, evidence: [], reason_codes: ['analysis_incomplete'] } });
  assert.match(undecided, /부분 분석.*권고 등급 미결정.*검토 필요.*입력 분석 미완료/);
  const pending = render({ status: 'pending', classification: null });
  assert.match(pending, /Qwen 분석 대기 중/);
  const failed = render({ status: 'failed', error_code: 'model_not_installed', classification: null });
  assert.match(failed, /분석 실패.*모델이 설치되어 있지 않습니다/);
  for (const html of [failed, pending]) assert.doesNotMatch(html, /권고 등급|internal-system-ip/);
  const table = renderToStaticMarkup(createElement(RequestTable, {
    rows: [{ ...decision, destination_id: 'gemini.google.com' }], open() {},
  }));
  assert.match(table, /상세에서 확인/);
});
const evidence = {
  policy_id: 'difc-local-v1', original_body_version: 1, original_analysis_id: 'evid-v1',
  original_grade: 'O', effective_grade: 'S', replacement_body_version: 4,
  replacement_analysis_id: 'evid-v4', replacement_original_grade: 'O', replacement_effective_grade: 'O',
};
function difcFlow(difc, overrides = {}) {
  const result = { decision_id: 'policy-1', created_at: request.created_at, action: 'MASK',
    reason_code: 'replacement_approved', analysis_id: 'evid-v4', difc, ...overrides };
  const analyses = versions.filter(version => version.analysis_id !== 'evid-v3').map(version => ({
    analysis_id: version.analysis_id, variant: version.body_version === 1 ? 'original' : 'masked',
    result: { input: { context: { received_at: request.created_at } }, status: 'success' },
  }));
  const html = renderToStaticMarkup(createElement(FlowView, {
    detail: { request, analyses, decisions: [result], transmission_events: [], exposure: {confirmed: 0, uncertain: 0, issues: []} },
    onSelectAnalysis: () => {},
  }));
  return html.slice(html.indexOf('정책 판정 기록'));
}

test('the decision links each exact body, preserves a missing intermediate link, and singles out the final basis', () => {
  const html = difcFlow({...evidence, body_versions: versions});
  assert.match(html, /원본 · v1.*evid-v1.*중간 마스킹본 · v2.*evid-v2.*중간 마스킹본 · v3.*연결된 분석 없음.*최종 마스킹본 · v4.*evid-v4.*판정 근거/);
  assert.equal(html.match(/ · 판정 근거/g)?.length, 1);
  assert.doesNotMatch(html, /evid-v3/);
});

test('an old receipt supplies only its recorded versions, and an explicit empty list means no body was checked', () => {
  const old = difcFlow(evidence);
  assert.match(old, /원본 · v1.*최종 마스킹본 · v4/);
  assert.doesNotMatch(old, /중간 마스킹본/);
  const noAnalysis = difcFlow({...evidence, body_versions: []}, {action: 'BLOCK', analysis_id: null});
  assert.match(noAnalysis, /검사한 본문 없음/);
  assert.doesNotMatch(noAnalysis, /원본 · v1/);
});

test('a held final attempt shows its reason and is labeled as an inspected body', () => {
  const hold = difcFlow({...evidence, body_versions: versions}, {action: 'HOLD', reason_code: 'mask_attempt_limit_reached'});
  assert.match(hold, /시도 한도에 도달했습니다.*mask_attempt_limit_reached.*마지막 검사본 · v4/);
  assert.doesNotMatch(hold, /최종 마스킹본/);
  const comparison = compare({server_decision: {...decision, source: 'difc', action: 'HOLD', reason_code: 'mask_attempt_store_unavailable'}});
  assert.match(comparison, /횟수를 확인할 수 없습니다.*mask_attempt_store_unavailable/);
});
