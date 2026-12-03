import { useCallback, useEffect, useRef, useState } from 'react';
import type { ProxyHealth, RouteCommand, RouteKind } from './routing.mjs';

export const descriptions = {
  loading: '설정 확인 중',
  direct: '',
  system: '보호를 켜면 세 AI 사이트를 팀 프록시로 보내고 다른 사이트는 직접 연결합니다.',
  active: '',
  changed: '기존 보호 설정을 해제한 뒤 다시 켜 주세요.',
  migration_failed: '이전 버전의 시연 프록시 설정을 해제하지 못했습니다. 기존 설정을 해제한 뒤 다시 켜 주세요.',
  conflict: '이 Chrome 프로필에서 별도 프록시를 사용 중입니다.',
  other: '다른 확장 프로그램이 프록시를 관리하고 있습니다.',
  managed: '이 프로필에서는 프록시 설정이 제한되어 있습니다.',
  error: '보호 상태를 확인할 수 없습니다.',
} satisfies Record<Exclude<RouteKind, 'legacy'> | 'loading' | 'error', string>;

export const proxyLabels = {
  loading: '설정 확인 중',
  checking: '연결 확인 중',
  connected: '프록시 응답 확인',
  unreachable: '프록시 응답 없음',
  inactive: '보호 꺼짐',
  unknown: '연결 확인 불가',
} satisfies Record<ProxyHealth | 'loading' | 'checking', string>;

type PopupKind = keyof typeof descriptions;
type ProbeState = keyof typeof proxyLabels;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function readKind(reply: unknown): PopupKind {
  if (isRecord(reply) && reply.ok === true && isRecord(reply.state)) {
    const { kind } = reply.state;
    if (typeof kind === 'string' && kind !== 'loading' && Object.hasOwn(descriptions, kind)) {
      return kind as PopupKind;
    }
  }
  return 'error';
}

function readHealth(reply: unknown): ProxyHealth {
  if (isRecord(reply)) {
    const { state } = reply;
    if (state === 'connected' || state === 'unreachable' || state === 'inactive') return state;
  }
  return 'unknown';
}

export function useProtection() {
  const [kind, setKind] = useState<PopupKind>('loading');
  const [health, setHealth] = useState<ProbeState>('loading');
  const [busy, setBusy] = useState(true);
  const [confirmed, setConfirmed] = useState(false);
  const route = useRef<PopupKind>('loading');
  const routeRevision = useRef(0);
  const probeRevision = useRef(0);

  const checkProxy = useCallback(async () => {
    const attempt = ++probeRevision.current;
    const revision = routeRevision.current;
    if (route.current !== 'active') {
      setHealth(route.current === 'error' ? 'unknown' : 'inactive');
      return;
    }
    setHealth('checking');
    let next: ProxyHealth = 'unknown';
    try {
      next = readHealth(await chrome.runtime.sendMessage({ type: 'check-team-proxy' }));
    } catch {
      // Chrome can suspend or restart the worker between the status and health calls.
    }
    if (attempt === probeRevision.current && revision === routeRevision.current) setHealth(next);
  }, []);

  const updateRoute = useCallback(async (command: RouteCommand) => {
    const revision = ++routeRevision.current;
    setBusy(true);
    let next: PopupKind = 'error';
    try {
      next = readKind(await chrome.runtime.sendMessage(command));
    } catch {
      // A disconnected worker is recoverable with the existing retry action.
    }
    if (revision !== routeRevision.current) return;
    if (next !== route.current) setConfirmed(false);
    route.current = next;
    setKind(next);
    setBusy(false);
    void checkProxy();
  }, [checkProxy]);

  useEffect(() => {
    const refresh = () => { void updateRoute({ type: 'status' }); };
    chrome.proxy.settings.onChange.addListener(refresh);
    refresh();
    const timer = window.setInterval(() => {
      if (route.current === 'active') void checkProxy();
    }, 15_000);
    return () => {
      chrome.proxy.settings.onChange.removeListener(refresh);
      window.clearInterval(timer);
      routeRevision.current++;
      probeRevision.current++;
    };
  }, [updateRoute, checkProxy]);

  return { kind, health, busy, confirmed, setConfirmed, updateRoute, checkProxy };
}
