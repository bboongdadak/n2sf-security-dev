import { parse } from 'lossless-json';

/** Keep Python integers exact without changing ordinary API counters to bigint. */
function parseNumber(source: string): number | bigint {
  const value = Number(source);
  if (/^-?\d+$/.test(source) && !Number.isSafeInteger(value)) return BigInt(source);
  return value;
}

export interface JsonDocument<T> {
  data: T;
  /** Untouched response text: never reserialize parsed values for audit export. */
  raw: string;
}

export function parseJsonDocument<T>(raw: string): JsonDocument<T> {
  return { data: parse(raw, undefined, { parseNumber }) as T, raw };
}
