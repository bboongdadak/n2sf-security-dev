import { useEffect, useState } from 'react';
import { parseJsonDocument } from './json';

export function useResource<T>(url: string | null, revision = 0) {
  const [state, setState] = useState<{ data: T | null; raw: string | null; loading: boolean; error: string | null; updatedAt: Date | null }>({ data: null, raw: null, loading: !!url, error: null, updatedAt: null });
  useEffect(() => {
    if (!url) {
      setState({ data: null, raw: null, loading: false, error: null, updatedAt: null });
      return;
    }
    const controller = new AbortController();
    let active = true;
    setState(previous => ({ ...previous, loading: true, error: null }));
    fetch(url, { signal: controller.signal, headers: { Accept: 'application/json' }, cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error(response.status === 404 ? '요청한 기록을 찾을 수 없습니다.' : `데이터를 가져오지 못했습니다. (${response.status})`);
        if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('관리자 API 연결을 확인해 주세요.');
        return parseJsonDocument<T>(await response.text());
      })
      .then(({ data, raw }) => { if (active) setState({ data, raw, loading: false, error: null, updatedAt: new Date() }); })
      .catch((error: unknown) => {
        if (!active || controller.signal.aborted) return;
        setState(previous => ({ ...previous, loading: false, error: error instanceof TypeError ? '서버에 연결할 수 없습니다. 연결 상태를 확인해 주세요.' : error instanceof Error ? error.message : '데이터를 가져오는 중 오류가 발생했습니다.' }));
      });
    return () => { active = false; controller.abort(); };
  }, [url, revision]);
  return state;
}

export function useDebounced<T>(value: T, delay = 250) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}
