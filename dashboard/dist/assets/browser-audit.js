/** Extension of the existing request detail panel. No extra dashboard or raw
 * restricted text. The prior IDs represent possible exposures, not receipts. */
export function browserAudit(F, detail) {
  const audit = detail.browser_audit;
  if (!audit) return null;
  const h = F.jsx;
  const many = F.jsxs;
  const state = {
    UI_WITHHELD: '입력창에서 전송 중단',
    NOT_RELEASED: '승인 미사용 · 전송 없음',
    AWAITING_RELEASE: '프록시 승인 사용 대기',
    POSSIBLE_EXPOSURE: '외부 노출 가능성 기록됨',
  }[audit.decision_state] ?? '미확인';
  function fields(entries) {
    return h('dl', {children: entries.flatMap(([key, value]) => [
      h('dt', {children: key}, key + '-key'),
      h('dd', {children: value ?? '미확인'}, key + '-value'),
    ])});
  }
  function analysis(label, data) {
    if (!data || !Object.keys(data).length) return null;
    return many('article', {className: 'classification-card', children: [
      h('h4', {children: label}),
      fields([
        ['분석 상태', data.status], ['추출 개체 수', data.entities],
        ['관계·속성 수', data.statements], ['추출 술어', data.predicates?.join(' · ') || '없음'],
        ['분석 오류', data.issues?.join(' · ') || '없음'],
        ['세부 검증 오류', data.diagnostics?.rejections?.map(r => `${r.stage}: ${r.reason} (${r.count})`).join(' · ') || '기록 없음'],
        ['모델 호출 수', data.diagnostics?.llm_calls],
      ]),
    ]});
  }
  const graph = audit.graph;
  const hasGraph = graph && Object.keys(graph).length > 0;
  const graphLabel = {clear: '검사 범위 내 위험 미탐지', block: '제한 결합 탐지', hold: '결합 검토 보류'};
  const prior = audit.related_requests?.length
    ? audit.related_requests.map(row => h('li', {children: h('a', {
        href: '/?request=' + encodeURIComponent(row.request_id),
        children: row.analysis_id,
      })}, row.analysis_id))
    : (audit.related_analysis_ids ?? []).map(id => h('li', {children: h('code', {children: id})}, id));
  return many('section', {className: 'analysis-section', 'aria-label': 'Browser Mode 실제 전송 기록', children: [
    h('h3', {children: 'Browser Mode · 실제 전송 기록'}),
    h('p', {className: 'muted', children: '합성 외부 시험 전용. 잠재 노출은 인증된 수신 영수증이 아닙니다.'}),
    fields([['처리 상태', state], ['전송 관측', audit.transmission_status],
      ['이전 잠재 노출', audit.prior_possible_exposures],
      ['외부 수신 증빙', '확인되지 않음']]),
    audit.network?.length ? h('ul', {className: 'classification-evidence', children: audit.network.map((e, i) =>
      h('li', {children: `${e.outcome}${e.status ? ' · HTTP ' + e.status : ''} · ${e.timestamp}`}, i))})
      : h('p', {className: 'muted', children: '실제 프록시 관측 이벤트 없음'}),
    analysis('원본 분석 요약', audit.original), analysis('마스킹본 분석 요약', audit.replacement),
    audit.mask_recovery && many('article', {className: 'classification-card', children: [
      h('h4', {children: '독립 제한 구절 제거 · 재검증'}),
      fields([['원본 모델 등급', audit.mask_recovery.original_model_grade],
        ['원본 분석 상태', audit.mask_recovery.original_analysis_status],
        ['원문 규칙 판정', audit.mask_recovery.source_grade],
        ['제거 근거', audit.mask_recovery.source_spans?.map(s => `${s.rule_id} (${s.start}–${s.end})`).join(' · ')],
        ['처리 상태', ({candidate_only:'재검증 미완료', replacement_approved:'대체 본문 승인', replacement_withheld:'대체 본문 전송 보류'})[audit.mask_recovery.status] ?? audit.mask_recovery.status]]),
      h('p', {className:'muted', children:'원본 분석의 불완전 상태는 유지합니다. 대체 본문에 대한 독립적 공개 및 결합 검증이 성공한 경우에만 마스킹을 승인합니다.'}),
    ]}),
    hasGraph && many('article', {className: 'classification-card', children: [
      h('h4', {children: '정보 결합 근거 · 잠재 노출 이력'}),
      fields([['판정', graphLabel[graph.status] ?? graph.status], ['검사 범위', graph.coverage],
        ['결합 규칙', graph.rule_predicates?.join(' · ') || '없음'],
        ['연결된 이전 분석', graph.matched_history_count], ['개체 연결 기준', graph.identity_basis]]),
      prior.length > 0 && many('div', {className: 'combination-graph', children: [
        h('strong', {children: '이전 잠재 노출 근거'}), h('ul', {children: prior}),
        h('p', {children: '↓ 현재 요청의 분석과 결합'}),
        h('strong', {children: graphLabel[graph.status] ?? graph.status}),
      ]}),
    ]}),
    h('small', {className: 'muted', children: '제한 원문은 저장하지 않으며, 과거에 보관하지 않은 개체·원문 근거는 복원하지 않습니다.'}),
  ]});
}
