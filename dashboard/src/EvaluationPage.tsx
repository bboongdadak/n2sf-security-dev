import { useState } from 'react';
import { useResource } from './api';
import { Badge } from './components/ui/badge';
import { Button } from './components/ui/button';
import { dateTime } from './format';
import { managementFetch } from './managementApi';

interface EvaluationCase {
  case_id: string;
  stage: 'classification' | 'aggregation' | 'difc';
  label: string;
  expected: string;
  actual: string;
  passed: boolean;
  reason_code: string;
}

interface EvaluationRun {
  run_id: string;
  suite_version: string;
  created_at: string;
  total: number;
  passed: number;
  accuracy: number;
  cases: EvaluationCase[];
}

const endpoint = '/api/manage/evaluations';
const labels: Record<string, string> = {
  ALLOW: '허용', BLOCK: '차단', MASK: '마스킹', HOLD: '보류',
  UNCLASSIFIED: '미분류', INVALID_MASK: '마스킹 검증 실패', ERROR: '실행 오류',
  COMBINED: '신규 결합 확인', NO_COMBINATION: '결합 없음', UNDETERMINED: '판단 유보',
};
const stages = { classification: '등급 분류', aggregation: '정보결합 추론', difc: '흐름 통제' };
const percent = new Intl.NumberFormat('ko-KR', { style: 'percent', maximumFractionDigits: 1 });

export function EvaluationPage() {
  const [revision, refresh] = useState(0);
  const history = useResource<{ items: EvaluationRun[] }>(endpoint, revision, 0, managementFetch);
  const [selectedId, select] = useState('');
  const [completed, setCompleted] = useState<EvaluationRun | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const runs = history.data?.items ?? [];
  const visible = completed && !runs.some(run => run.run_id === completed.run_id)
    ? [completed, ...runs] : runs;
  const selected = visible.find(run => run.run_id === selectedId) ?? visible[0];

  async function evaluate() {
    setRunning(true);
    setError('');
    try {
      const response = await managementFetch(endpoint, {
        method: 'POST', credentials: 'same-origin',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: '{}',
      });
      if (!response.ok) {
        throw new Error(response.status === 401 || response.status === 403
          ? '기관 관리자 권한을 확인해 주세요.' : `평가 실행에 실패했습니다. (${response.status})`);
      }
      const run = await response.json() as EvaluationRun;
      setCompleted(run);
      select(run.run_id);
      refresh(value => value + 1);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : '평가 서버에 연결할 수 없습니다.');
    } finally {
      setRunning(false);
    }
  }

  return <section className="panel space-y-4" aria-label="합성 데이터 보안 평가">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2>합성 데이터 평가</h2>
        <p className="muted">고정된 합성 자료로 등급 분류, 과거·현재 정보의 결합 추론, DIFC 전송 판정을 검증합니다.
          Qwen 추출 정확도와 실제 웹 전송 성능은 평가 범위에서 제외됩니다.</p>
      </div>
      <Button onClick={evaluate} disabled={running}>{running ? '평가 실행 중…' : '평가 실행'}</Button>
    </div>
    {error && <p role="alert">{error}</p>}
    {history.error && <div role="alert" className="flex items-center gap-2">
      {history.error}<Button variant="outline" size="sm" onClick={() => refresh(value => value + 1)}>이력 다시 조회</Button>
    </div>}
    <div aria-live="polite">
      {selected
        ? <p className="font-medium">사례 일치율 {percent.format(selected.accuracy)} · {selected.total}건 중 {selected.passed}건 통과</p>
        : <p className="muted">{history.loading ? '실행 이력을 불러오는 중입니다.' : !history.error && '이 기관의 평가 이력이 없습니다.'}</p>}
    </div>
    {selected && <>
      <label className="flex flex-wrap items-center gap-2 text-sm font-medium">
        실행 이력 (최근 20건)
        <select value={selected.run_id} onChange={event => select(event.target.value)}
          className="rounded-md border border-solid border-input bg-background px-2 py-1.5">
          {visible.slice(0, 20).map(run => <option key={run.run_id} value={run.run_id}>
            {dateTime(run.created_at, true)} · {run.passed}/{run.total} · {run.run_id.slice(0, 8)}
          </option>)}
        </select>
      </label>
      <p className="muted text-sm">평가 세트 <code>{selected.suite_version}</code></p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm" aria-label="합성 평가 사례별 결과">
          <thead><tr>{['단계', '합성 사례', '기대', '실제', '결과', '판정 사유'].map(heading =>
            <th className="px-3 py-2" key={heading}>{heading}</th>)}</tr></thead>
          <tbody>{selected.cases.map(item => <tr key={item.case_id} className="border-t border-solid border-input">
            <td className="whitespace-nowrap px-3 py-2">{stages[item.stage]}</td>
            <td className="px-3 py-2">{item.label}</td>
            <td className="px-3 py-2">{labels[item.expected] ?? item.expected}</td>
            <td className="px-3 py-2">{labels[item.actual] ?? item.actual}</td>
            <td className="px-3 py-2"><Badge variant={item.passed ? 'green' : 'red'}>{item.passed ? '통과' : '실패'}</Badge></td>
            <td className="px-3 py-2"><code>{item.reason_code}</code></td>
          </tr>)}</tbody>
        </table>
      </div>
    </>}
  </section>;
}
