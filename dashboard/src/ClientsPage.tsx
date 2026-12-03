import { useState } from 'react';
import { useResource } from './api';
import { Badge } from './components/ui/badge';
import { Button } from './components/ui/button';
import { dateTime } from './format';
import { managementFetch } from './managementApi';
import type { Health } from './types';

type Connection = 'online' | 'stale' | 'offline' | 'unknown';
type Client = {
  kind: 'extension' | 'proxy';
  client_id: string | null;
  last_seen_at: string | null;
  protection: 'on' | 'off' | 'unknown' | null;
  version: string | null;
  status: Connection;
};
type ClientList = {
  items: Client[];
  heartbeat_interval_seconds: number;
  stale_after_seconds: number;
  offline_after_seconds: number;
};

const states = {
  online: ['연결됨', 'green'], stale: ['상태 보고 지연', 'amber'],
  offline: ['연결 끊김 추정', 'red'], unknown: ['연결 미확인', 'neutral'],
} as const;
const protectionLabels = { on:'켜짐', off:'꺼짐', unknown:'미확인' };

export function ClientsPage() {
  const [refresh, setRefresh] = useState(0);
  const clients = useResource<ClientList>('/api/clients', refresh, 15000, managementFetch);
  const health = useResource<Health>('/health', refresh, 15000);
  const data = clients.error ? null : clients.data;
  return <div className="grid gap-4">
    <section className="panel p-5" aria-labelledby="client-connections">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="client-connections">클라이언트 연결 상태</h2>
        <Button variant="outline" size="sm" onClick={() => setRefresh(n => n + 1)}>새로고침</Button>
      </div>
      {clients.error && <p role="alert">{clients.error}</p>}
      {!clients.error && !data && <p role="status">연결 정보를 불러오는 중입니다.</p>}
      {data && <>
        <ul className="m-0 grid list-none gap-3 p-0 sm:grid-cols-2">
          {data.items.map(client => <li key={client.kind + (client.client_id ?? '')}
            className="rounded-md border border-solid border-input p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3>{client.kind === 'extension' ? 'Chrome 확장' : '팀 프록시'}</h3>
              <Badge variant={states[client.status][1]}>{states[client.status][0]}</Badge>
            </div>
            <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              {client.kind === 'extension' && client.client_id && <><dt>설치 ID</dt><dd title={client.client_id}>{client.client_id.slice(0,8)}</dd></>}
              {client.version && <><dt>버전</dt><dd>{client.version}</dd></>}
              {client.protection && <><dt>마지막 보호 상태</dt><dd>{protectionLabels[client.protection]}</dd></>}
              <dt>마지막 보고</dt><dd>{client.last_seen_at ? dateTime(client.last_seen_at, true) : '수신 이력 없음'}</dd>
            </dl>
          </li>)}
        </ul>
        <p className="mt-3 text-sm">클라이언트가 {data.heartbeat_interval_seconds}초마다 상태를 보고합니다. 마지막 보고 후 {data.stale_after_seconds}초가 지나면 지연, {data.offline_after_seconds}초가 지나면 연결 끊김 추정으로 표시합니다.</p>
        {data.items.some(c => c.status === 'unknown') && <p className="text-sm">확장을 설치한 Chrome에서 로컬 대시보드를 열면 확장이 연결됩니다. 프록시는 관리자 API와 같은 수집 토큰으로 실행해야 합니다.</p>}
      </>}
    </section>
    <section className="panel p-5" aria-labelledby="service-connections">
      <h2 id="service-connections">관리자 서비스</h2>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt>관리자 API</dt><dd>{health.error ? '응답 미확인' : health.data ? '응답 확인' : '확인 중'}</dd>
        <dt>감사 DB</dt><dd>{health.error ? '연결 미확인' : health.data ? String(health.data.database) : '확인 중'}</dd>
      </dl>
    </section>
  </div>;
}
