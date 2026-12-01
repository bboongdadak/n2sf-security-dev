const origin = 'http://n2sf-demo.test:18000';
const outcomes = {
  ALLOW: [200, 'RECEIVED', '전송 허용'],
  MASK: [200, 'RECEIVED', '마스킹 후 전송'],
  BLOCK: [403, 'NOT_FORWARDED', '전송 차단'],
  HOLD: [422, 'NOT_FORWARDED', '전송 보류'],
};

export function parseObservation(event) {
  if (event.method !== 'POST' || event.url !== origin + '/chat' ||
      event.initiator !== origin || event.frameId !== 0 || event.tabId < 0) return null;
  const values = new Map();
  for (const {name, value} of event.responseHeaders ?? []) {
    const key = name.toLowerCase();
    if (!['x-n2sf-action', 'x-n2sf-outcome', 'x-n2sf-grade'].includes(key)) continue;
    if (values.has(key)) return null;
    values.set(key, value);
  }
  const action = values.get('x-n2sf-action');
  const grade = values.get('x-n2sf-grade');
  if (!Object.hasOwn(outcomes, action) || !['C','S','O','UNRESOLVED'].includes(grade)) return null;
  const [expectedStatus, expectedOutcome, label] = outcomes[action];
  if (event.statusCode !== expectedStatus || values.get('x-n2sf-outcome') !== expectedOutcome) return null;
  const summary = label + ' · 원본 권고 등급 ' + (grade === 'UNRESOLVED' ? '미결정' : grade);
  return {action, grade, summary};
}
