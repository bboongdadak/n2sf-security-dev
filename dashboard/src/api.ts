import { useEffect, useState } from 'react';
import { parseJsonDocument } from './json';

export const LIVE_LOG_INTERVAL = 2000;

export function useResource<T>(url: string | null, revision = 0, pollMs = 0,
  fetchResource: (path: string, init?: RequestInit) => Promise<Response> = fetch) {
  const empty={data:null,raw:null,loading:!!url,error:null,updatedAt:null,url};
  const [state, setState] = useState<{ data: T | null; raw: string | null; loading: boolean; error: string | null; updatedAt: Date | null;url:string|null }>(empty);
  useEffect(() => {
    if (!url) {
      setState({ data: null, raw: null, loading: false, error: null, updatedAt: null,url:null });
      return;
    }
    const controller = new AbortController();
    const endpoint = url;
    let timer: number | undefined;
    let inFlight = false;
    let notified = false;

    function schedule(delay: number) {
      window.clearTimeout(timer);
      if (pollMs && document.visibilityState === 'visible' && !controller.signal.aborted) {
        timer = window.setTimeout(read, delay);
      }
    }
    async function read() {
      if (inFlight || controller.signal.aborted) return;
      inFlight = true;
      notified = false;
      try {
        const response = await fetchResource(endpoint, { signal: controller.signal, headers: { Accept: 'application/json' }, cache: 'no-store' });
        if (!response.ok) throw new Error(response.status === 404 ? '요청한 기록을 찾을 수 없습니다.' : `데이터를 가져오지 못했습니다. (${response.status})`);
        if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('관리자 API 연결을 확인해 주세요.');
        const result = parseJsonDocument<T>(await response.text());
        if (!controller.signal.aborted) {
          setState(previous => ({ data: previous.url===url && previous.raw === result.raw ? previous.data : result.data, raw: result.raw, loading: false, error: null, updatedAt: new Date(),url }));
        }
      } catch (error: unknown) {
        if (controller.signal.aborted) return;
        setState(previous => ({ ...previous, loading: false, error: error instanceof TypeError ? '서버에 연결할 수 없습니다. 연결 상태를 확인해 주세요.' : error instanceof Error ? error.message : '데이터를 가져오는 중 오류가 발생했습니다.' }));
      } finally {
        inFlight = false;
        schedule(notified ? 0 : pollMs);
      }
    }
    function changed() {
      if (document.visibilityState !== 'visible') {
        window.clearTimeout(timer);
        return;
      }
      if (inFlight) notified = true;
      else schedule(40);
    }
    setState(previous => previous.url===url?{ ...previous, loading: true, error: null }:empty);
    void read();
    if (pollMs) {
      document.addEventListener('n2sf-audit-committed', changed);
      document.addEventListener('visibilitychange', changed);
    }
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      document.removeEventListener('n2sf-audit-committed', changed);
      document.removeEventListener('visibilitychange', changed);
    };
  }, [url, revision, pollMs, fetchResource]);
  return state.url===url?state:empty;
}

export function useDebounced<T>(value: T, delay = 250) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}
