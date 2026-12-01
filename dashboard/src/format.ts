import type { Action, Outcome } from './types';

export const actions: Record<Action, { label: string; tone: string; color: string }> = {
  ALLOW: { label: '허용', tone: 'green', color: '#16856c' },
  MASK: { label: '마스킹', tone: 'blue', color: '#648ba7' },
  BLOCK: { label: '차단', tone: 'red', color: '#c56b62' },
  HOLD: { label: '보류', tone: 'amber', color: '#c79a4c' },
  PENDING: { label: '판정 대기', tone: 'neutral', color: '#b3bec1' },
};
export const outcomes: Record<Outcome, { label: string; tone: string; description: string }> = {
  BROWSER_ONLY: { label: '브라우저 판정만', tone: 'neutral', description: '확장이 입력창에서 판단했습니다. 외부 수신 여부는 관측하지 않았습니다.' },
  UPSTREAM_RESPONDED: { label: '응답 관측', tone: 'green', description: '상대 서버의 응답을 관측했습니다.' },
  UPSTREAM_UNCONFIRMED: { label: '전송 불확실', tone: 'amber', description: '상대 서버가 정보를 받았는지 확인되지 않았습니다.' },
  NOT_FORWARDED: { label: '전송 중단', tone: 'neutral', description: '프록시가 외부로의 전송을 중단했습니다.' },
  PENDING: { label: '결과 대기', tone: 'neutral', description: '아직 전송 결과가 도착하지 않았습니다.' },
};
export const browserReasons: Record<string, string> = {
  public_approved: '공개 승인 예문', shared_code: '공유 코드 마스킹 규칙',
  restricted_key: '비밀키 표식 감지', public_unconfirmed: '공개 승인 미확인',
  unsupported_input: '첨부 또는 입력 형식 미확인', mask_unconfirmed: '마스킹 반영 미확인',
};
export const analysisLabels: Record<string, string> = { success: '분석 완료', partial: '부분 분석', failed: '분석 실패' };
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
