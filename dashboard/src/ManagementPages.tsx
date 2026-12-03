import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { ClientsPage as Clients } from './ClientsPage';
import { EvaluationPage as Evaluation } from './EvaluationPage';
import { Button } from './components/ui/button';
import { managementFetch, SESSION_EXPIRED, setManagerOrganization } from './managementApi';
import { PolicyEditor } from './PolicyEditor';

type ManagerSession = {
  configured?: boolean;
  local_login_enabled?: boolean;
  authenticated: boolean;
  organization_id: string | null;
};
const sessionEndpoint = '/api/manage/session';

function signedOut(session: ManagerSession | null): ManagerSession {
  return { ...session, authenticated: false, organization_id: null };
}

function ManagerArea({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<ManagerSession | null>(null);
  const [organization, setOrganization] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const request = new AbortController();
    function expired() {
      setManagerOrganization(null);
      setSession(signedOut);
      setError('관리자 세션이 만료되었습니다. 다시 로그인해 주세요.');
    }
    window.addEventListener(SESSION_EXPIRED, expired);
    async function load() {
      try {
        const response = await fetch(sessionEndpoint, { signal: request.signal, credentials: 'same-origin', cache: 'no-store' });
        if (!response.ok) throw new Error();
        const current: ManagerSession = await response.json();
        if (!request.signal.aborted) {
          setManagerOrganization(current.organization_id); setSession(current); setError('');
        }
      } catch {
        if (!request.signal.aborted) setError('관리자 인증 서비스에 연결할 수 없습니다.');
      }
    }
    void load();
    return () => { request.abort(); window.removeEventListener(SESSION_EXPIRED, expired); };
  }, [revision]);

  function submitCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const key = String(new FormData(form).get('key') ?? '');
    form.reset();
    void signIn({ organization_id: organization.trim(), key });
  }

  async function signIn(credentials?: { organization_id: string; key: string }) {
    setError(''); setBusy(true);
    try {
      const response = await fetch(credentials ? sessionEndpoint : `${sessionEndpoint}/local`, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credentials ?? {}),
      });
      if (!response.ok) {
        setError(credentials && (response.status === 401 || response.status === 403)
          ? '기관 ID와 관리자 키를 확인해 주세요.' : '관리자 세션을 시작할 수 없습니다.');
        return;
      }
      const current: ManagerSession = await response.json();
      setManagerOrganization(current.organization_id);
      setSession(previous => ({ ...previous, ...current }));
    } catch { setError('관리자 인증 서비스에 연결할 수 없습니다.'); }
    finally { setBusy(false); }
  }

  async function signOut() {
    setBusy(true); setError('');
    try {
      const response = await managementFetch(sessionEndpoint, { method: 'DELETE' });
      if (!response.ok && response.status !== 401) throw new Error();
      setManagerOrganization(null); setSession(signedOut);
    } catch { setError('로그아웃을 완료하지 못했습니다. 다시 시도해 주세요.'); }
    finally { setBusy(false); }
  }

  const alert = error && <p role="alert" className="text-sm text-destructive">{error}</p>;
  if (!session) return <section className="panel space-y-3 p-5">
    {error ? <>{alert}<Button variant="outline" size="sm" onClick={() => setRevision(value => value + 1)}>다시 확인</Button></>
      : <p role="status">관리자 세션을 확인하고 있습니다.</p>}
  </section>;
  if (!session.authenticated) return <section className="panel space-y-4 p-5">
    <h2>기관 관리자 인증</h2>
    {session.local_login_enabled === true ? <Button type="button" disabled={busy} onClick={() => void signIn()}>
      {busy ? '입장 중' : '로컬 기관으로 입장'}
    </Button> : session.configured === false ? <>
      <p>관리자 API에 기관별 관리자 키를 설정하면 이 화면을 사용할 수 있습니다. 서버 설정 이름은 <code>N2SF_ADMIN_MANAGER_KEYS</code>입니다.</p>
      <Button variant="outline" size="sm" onClick={() => setRevision(value => value + 1)}>설정 다시 확인</Button>
    </> : <form onSubmit={submitCredentials} className="grid max-w-sm gap-4">
      <label className="grid gap-1.5 text-sm font-medium">기관 ID
        <input className="rounded-md border border-solid border-input bg-background px-3 py-2" name="organization_id"
          autoComplete="off" value={organization} onChange={event => setOrganization(event.target.value)} required />
      </label>
      <label className="grid gap-1.5 text-sm font-medium">관리자 키
        <input className="rounded-md border border-solid border-input bg-background px-3 py-2" name="key" type="password"
          autoComplete="off" spellCheck={false} required />
      </label>
      <Button type="submit" disabled={busy || !organization.trim()}>{busy ? '확인 중' : '기관 관리자로 로그인'}</Button>
    </form>}
    {alert}
  </section>;
  return <div className="grid gap-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="text-sm font-medium">관리 기관 · {session.organization_id}</span>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => void signOut()}>기관 로그아웃</Button>
    </div>
    {alert}
    {children}
  </div>;
}

export function PolicyPage() { return <ManagerArea><PolicyEditor /></ManagerArea>; }
export function ClientsPage() { return <ManagerArea><Clients /></ManagerArea>; }
export function EvaluationPage() { return <ManagerArea><Evaluation /></ManagerArea>; }
