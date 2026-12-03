import { useCallback, useEffect, useState } from 'react';
import { Button } from './components/ui/button';
import { managementFetch } from './managementApi';

type Kind = 'classification' | 'inference' | 'transfer';
type PolicyDocument = { version?: string; [field: string]: unknown };
type Revision = { kind: Kind; revision: number; version: string; created_at: string | null };
type Policy = Revision & { document: PolicyDocument; source: 'database' | 'startup' | 'template' };
type Catalogue = { organization_id: string; items: Policy[]; history: Revision[] };
type Draft = { text: string; revision: number; version: string };
const path = '/api/manage/policies';
const kinds: Record<Kind, { label: string; usage: string }> = {
  classification: { label: '분류 기준', usage: '감사 분석과 Qwen 판정 서버에서 사용하는 C/S/O 분류 기준입니다.' },
  inference: { label: '결합 규칙', usage: '정보결합 엔진이 이 기관의 규칙을 조회하도록 연동하면 위험 추론에 적용됩니다.' },
  transfer: { label: '전송 정책', usage: '목적지별로 팀 판정 유지(team_policy), 보류(hold), 차단(block) 중 하나를 지정합니다.' },
};
const sources = { database: '저장된 정책', startup: '서버 시작 설정', template: '기본 양식' };
const asText = (policy: Policy) => JSON.stringify(policy.document, null, 2);
const historyTime = new Intl.DateTimeFormat('ko-KR', { dateStyle: 'short', timeStyle: 'short', timeZone: 'Asia/Seoul' });

export function PolicyEditor() {
  const [kind, setKind] = useState<Kind>('classification');
  const [catalogue, setCatalogue] = useState<Catalogue | null>(null);
  const [drafts, setDrafts] = useState<Partial<Record<Kind, Draft>>>({});
  const [conflicts, setConflicts] = useState<Partial<Record<Kind, boolean>>>({});
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const current = catalogue?.items.find(item => item.kind === kind);
  const draft = drafts[kind];

  const read = useCallback(async (signal?: AbortSignal, reset?: Kind) => {
    setError(''); setNotice(''); setBusy(true);
    try {
      const response = await managementFetch(path, { signal });
      if (!response.ok) throw new Error();
      const latest: Catalogue = await response.json();
      if (signal?.aborted) return;
      setCatalogue(latest);
      if (reset) {
        setDrafts(previous => ({ ...previous, [reset]: undefined }));
        setConflicts(previous => ({ ...previous, [reset]: false }));
      }
    } catch {
      if (!signal?.aborted) setError('정책 목록을 불러올 수 없습니다.');
    } finally { if (!signal?.aborted) setBusy(false); }
  }, []);

  useEffect(() => {
    const request = new AbortController();
    void read(request.signal);
    return () => request.abort();
  }, [read]);

  async function save() {
    if (!current || !draft || conflicts[kind]) return;
    setError(''); setNotice('');
    let document: PolicyDocument;
    try {
      const value: unknown = JSON.parse(draft.text);
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
      document = value as PolicyDocument;
    } catch { setError('정책 내용을 올바른 JSON 객체로 입력해 주세요.'); return; }
    if (typeof document.version !== 'string' || !document.version.trim() || document.version === draft.version) {
      setError('변경한 정책에 새 version 값을 입력해 주세요.'); return;
    }
    setBusy(true);
    try {
      const response = await managementFetch(`${path}/${kind}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ expected_revision: draft.revision, document }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        if (response.status === 409 && body?.detail === 'policy_version_in_use') {
          setError('이미 사용한 정책 버전입니다. 사용한 적 없는 version 값을 입력해 주세요.'); return;
        }
        if (response.status === 409) {
          setConflicts(previous => ({ ...previous, [kind]: true }));
          setError('현재 저장된 버전과 충돌했습니다. 편집 내용은 남아 있습니다. 최신본을 읽고 변경 사항을 다시 적용해 주세요.'); return;
        }
        const reason = typeof body?.detail === 'string' && /^[a-zA-Z0-9_.: ()-]{1,180}$/.test(body.detail) ? body.detail : '';
        setError(`정책을 저장할 수 없습니다. 기관 ID와 정책 형식을 확인해 주세요.${reason ? ' (' + reason + ')' : ''}`); return;
      }
      const saved: Policy = await response.json();
      setCatalogue(previous => previous && ({
        ...previous,
        items: previous.items.map(item => item.kind === kind ? { ...saved, source: 'database' } : item),
        history: [saved, ...previous.history.filter(item => item.kind !== kind || item.revision !== saved.revision)],
      }));
      setDrafts(previous => ({ ...previous, [kind]: undefined }));
      setNotice(`${kinds[kind].label} ${saved.version} 버전을 저장했습니다.`);
    } catch { setError('저장 결과를 확인할 수 없습니다. 최신 정책을 조회해 주세요.'); }
    finally { setBusy(false); }
  }

  const history = catalogue?.history.filter(item => item.kind === kind) ?? [];
  return <section className="panel grid gap-4 p-5">
    <div className="flex flex-wrap gap-2" role="group" aria-label="정책 종류">
      {(Object.entries(kinds) as [Kind, { label: string; usage: string }][]).map(([key, { label }]) =>
        <Button key={key} variant={key === kind ? 'default' : 'outline'} size="sm" aria-pressed={key === kind} disabled={busy}
          onClick={() => { setKind(key); setError(''); setNotice(''); }}>{label}</Button>)}
    </div>
    {current && <>
      <div><h2>{kinds[kind].label}</h2><p className="mt-1 text-sm text-muted-foreground">{kinds[kind].usage}</p></div>
      <p className="text-sm">{sources[current.source]} · 버전 {current.version} · 리비전 {current.revision}</p>
      <label className="grid gap-2 text-sm font-medium">정책 JSON
        <textarea className="min-h-72 w-full rounded-md border border-solid border-input bg-background p-3 font-mono text-sm"
          value={draft?.text ?? asText(current)} disabled={busy} spellCheck={false}
          onChange={event => {
            const text = event.target.value;
            setDrafts(previous => ({
              ...previous, [kind]: text === asText(current) ? undefined : {
                text, revision: draft?.revision ?? current.revision, version: draft?.version ?? current.version,
              },
            }));
            setNotice(''); setError('');
          }} />
      </label>
      <div className="flex flex-wrap gap-2">
        <Button disabled={busy || !draft || !!conflicts[kind]} onClick={() => void save()}>새 버전 저장</Button>
        <Button variant="outline" disabled={busy} onClick={() => void read(undefined, kind)}>
          {draft ? '내 편집을 버리고 최신본 읽기' : '최신 정책 조회'}
        </Button>
      </div>
      {conflicts[kind] && !error && <p role="status">최신 정책을 다시 읽어야 저장할 수 있습니다.</p>}
    </>}
    {busy && <p role="status">정책을 처리하고 있습니다.</p>}
    {error && <div role="alert" className="grid justify-items-start gap-2 text-sm text-destructive">
      {error}{!current && <Button variant="outline" size="sm" disabled={busy} onClick={() => void read()}>다시 시도</Button>}
    </div>}
    {notice && <p role="status">{notice}</p>}
    {catalogue && <section className="grid gap-2"><h3>저장 이력</h3>
      {history.length ? <ul className="grid list-none gap-2 p-0">{history.map(item =>
        <li key={item.revision} className="flex flex-wrap items-center gap-3 text-sm">
          <strong>{item.version}</strong><span>리비전 {item.revision}</span>
          {item.created_at && <time dateTime={item.created_at}>{historyTime.format(new Date(item.created_at))}</time>}
        </li>)}</ul> : <p className="text-sm text-muted-foreground">저장된 변경 이력이 없습니다.</p>}
    </section>}
  </section>;
}
