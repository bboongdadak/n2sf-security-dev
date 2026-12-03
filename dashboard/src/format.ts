import type { Action, Outcome } from './types';

const serviceNames: Record<string, string> = {
  'gemini.google.com': 'Gemini', 'chatgpt.com': 'ChatGPT', 'chat.openai.com': 'ChatGPT',
  'claude.ai': 'Claude', 'grok.com': 'Grok',
};
export function serviceName(domain?: string | null) {
  return serviceNames[domain ?? ''] ?? domain ?? '서비스 미확인';
}
export function isQwenSource(source?: string | null): source is 'browser_qwen' | 'gemini_qwen' {
  return source === 'browser_qwen' || source === 'gemini_qwen';
}
export function qwenPolicyLabel(source: string, provider?: string | null) {
  return (source === 'gemini_qwen' ? 'Gemini' : serviceName(provider)) + ' · Qwen 전송 정책';
}

type StatusTone = 'green' | 'blue' | 'red' | 'amber' | 'neutral';
export const actions: Record<Action, { label: string; tone: StatusTone; color: string }> = {
  ALLOW: { label: '허용', tone: 'green', color: '#16856c' },
  MASK: { label: '마스킹', tone: 'blue', color: '#648ba7' },
  BLOCK: { label: '차단', tone: 'red', color: '#c56b62' },
  HOLD: { label: '보류', tone: 'amber', color: '#c79a4c' },
  PENDING: { label: '판정 대기', tone: 'neutral', color: '#b3bec1' },
};
export const outcomes: Record<Outcome, { label: string; tone: StatusTone; description: string }> = {
  BROWSER_ONLY: { label: '외부 수신 미확인', tone: 'neutral', description: '확장이 입력창에서 처리한 결과입니다. 외부 수신 여부는 관측하지 않았습니다.' },
  UPSTREAM_RESPONDED: { label: '응답 관측', tone: 'green', description: '상대 서버의 응답을 관측했습니다.' },
  UPSTREAM_UNCONFIRMED: { label: '전송 불확실', tone: 'amber', description: '상대 서버가 정보를 받았는지 확인되지 않았습니다.' },
  NOT_FORWARDED: { label: '전송 중단', tone: 'neutral', description: '프록시가 외부로의 전송을 중단했습니다.' },
  PENDING: { label: '결과 대기', tone: 'neutral', description: '아직 전송 결과가 도착하지 않았습니다.' },
};
export const browserReasons: Record<string, string> = {
  public_approved: '공개 승인 예문', shared_code: '공유 코드 마스킹 규칙',
  restricted_key: '비밀키 표식 감지', public_unconfirmed: '공개 승인 미확인',
  unsupported_input: '첨부 또는 입력 형식 미확인', mask_unconfirmed: '마스킹 반영 미확인',
  server_allowed: '서버 판정에 따라 전송 요청', server_masked: '서버가 승인한 마스킹본으로 전송 요청',
  server_blocked: '서버 정책에 따른 차단', server_held: '전송 보류',
  server_unavailable: '서버 판정 확인 실패',
  notice_send_requested: '승인된 차단 안내문을 AI에 전송 요청',
  notice_not_allowed: '차단 안내문 그대로의 전송 승인 없음',
  notice_unconfirmed: '입력창에서 차단 안내문 전송 조건 미확인',
  draft_changed: '초안 변경으로 전송 중단',
  composer_interrupted: '입력창 검사 중단',
};
export const analysisLabels: Record<string, string> = { success: '분석 완료', partial: '부분 분석', failed: '분석 실패' };
export function policyReason(code: string) {
  switch (code) {
    case 'qwen_public_approved': return '원문의 O 등급 공개 승인과 팀 판정에서 결합 후 O 등급 및 전송 권한을 확인했습니다.';
    case 'qwen_unclassified_reviewed': return '최초 분류는 미결정이었습니다. 후속 검사에서 원문과 결합 후 등급이 O이고 결합 위험이 없으며 외부 AI 전송 권한이 있어 전송을 허용했습니다.';
    case 'qwen_confidential': return '팀 분류기가 원문에서 C 등급 근거를 확인해 전송을 차단했습니다.';
    case 'organization_destination_block': return '기관의 목적지 정책이 이 서비스로의 전송을 차단했습니다.';
    case 'organization_destination_hold': return '기관의 목적지 정책이 이 서비스로의 전송을 보류했습니다.';
    case 'qwen_sensitive_blocked': return '팀 분류기가 원문에서 S 등급 근거를 확인해 전송을 차단했습니다.';
    case 'qwen_combination_masked': return '정보 결합으로 S가 된 구간을 가렸습니다. 마스킹본의 O 등급을 재확인해 전송을 승인했습니다.';
    case 'qwen_combination_blocked': return '정보 결합 후 보안등급이 외부 AI 전송 기준을 초과합니다.';
    case 'qwen_combination_unverified': return '팀 서버에서 현재 요청의 전송 권한과 결합 후 등급을 확인하는 데 필요한 근거를 받지 못했습니다.';
    case 'qwen_combination_provider_missing': return '이 서비스의 정보결합 검사 담당 모듈이 연결되지 않아 후속 검사를 진행할 수 없습니다.';
    case 'qwen_permission_denied': return '이 요청에 외부 AI 전송 권한이 없습니다.';
    case 'qwen_classification_unresolved': return '팀 분류 결과에서 원문을 전송할 근거를 확인할 수 없습니다.';
    case 'qwen_mask_unverified': return '마스킹본의 재검사를 통과하지 못해 전송을 보류했습니다.';
    case 'qwen_analysis_unavailable': return '로컬 Qwen 분석을 완료할 수 없어 전송을 보류했습니다.';
    case 'qwen_analysis_timeout': return '서버가 제한 시간 안에 판정을 완료하지 못해 전송을 보류했습니다.';
    case 'qwen_analysis_busy': return '로컬 모델이 다른 요청을 검사하고 있어 전송을 보류했습니다.';
    case 'qwen_model_warming': return '로컬 GPU에 모델을 준비하는 중이어서 이번 문장은 보내지 않았습니다.';
    case 'qwen_audit_unavailable': return '판정 근거를 기록할 수 없어 전송을 보류했습니다.';
    case 'qwen_fresh_request_required': return '이미 처리된 전송 승인입니다. 보내기를 다시 눌러 새 판정을 요청해 주세요.';
    case 'fixture_public': return '공개 승인 예문과 일치합니다.';
    case 'fixture_masked': return '예문 규칙에 따라 코드가 포함된 부분을 마스킹합니다.';
    case 'fixture_restricted': return '시연 차단 규칙에 해당합니다.';
    case 'fixture_unrecognized': return '예문 규칙에서 공개 승인을 확인할 수 없습니다.';
    case 'review_required': return '전송 전에 정책 검토가 필요합니다.';
    case 'synthetic_authorized_transfer': return '시연 정책이 이 자료의 전송을 승인했습니다.';
    case 'replacement_approved': return '마스킹본이 재검사를 통과해 전송을 승인했습니다.';
    case 'replacement_still_sensitive': return '마스킹한 문장에 민감한 정보가 남아 전송을 보류했습니다.';
    case 'mask_attempt_limit_reached': return '이 요청의 마스킹 시도 한도에 도달했습니다.';
    case 'mask_attempt_store_unavailable': return '마스킹 시도 횟수를 확인할 수 없습니다.';
    default: return code;
  }
}
export function actionKey(action: string | null | undefined): Action { return action && action in actions ? action as Action : 'PENDING'; }
export function outcomeKey(outcome: string | null | undefined): Outcome { return outcome && outcome in outcomes ? outcome as Outcome : 'PENDING'; }
export function number(value: number | undefined | null) { return (value ?? 0).toLocaleString('ko-KR'); }
export function shortId(id: string) { return id.slice(0, 8); }
export function dateTime(value: string | null | undefined, includeDate = false) {
  if (!value) return '기록 없음';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '시각 미확인';
  return new Intl.DateTimeFormat('ko-KR', { timeZone: 'Asia/Seoul', ...(includeDate ? { month: '2-digit', day: '2-digit' } as const : {}), hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(date);
}
export function spanText(text: string, start: number, end: number) { return Array.from(text).slice(start, end).join(''); }
