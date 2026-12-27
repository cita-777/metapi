import { asNonEmptyString } from './values.js';

export type HeaderSource = { get(name: string): string | null } | Record<string, unknown>;

function* headerStrings(raw: unknown): Generator<string> {
  const entries = Array.isArray(raw) ? raw : [raw];
  for (const entry of entries) {
    const text = asNonEmptyString(entry);
    if (text) yield text;
  }
}

function* matchingHeaderValues<T>(
  headers: Record<string, T> | undefined,
  key: string,
  trimNames: boolean,
): Generator<T> {
  if (!headers) return;
  const target = (trimNames ? key.trim() : key).toLowerCase();
  for (const [name, raw] of Object.entries(headers)) {
    if ((trimNames ? name.trim() : name).toLowerCase() === target) yield raw;
  }
}

export function headerValueToString(raw: unknown): string | null {
  for (const text of headerStrings(raw)) return text;
  return null;
}

// 空头或纯空白视同缺失（undefined），允许回退；只有 Bearer 方案名视同空凭据（''），不回退。
export function extractBearerToken(authorization: string | undefined): string | undefined {
  return asNonEmptyString(authorization)?.replace(/^Bearer(?:\s+|$)/i, '');
}

export function getHeaderValues(headers: Record<string, unknown> | undefined, key: string): string[] {
  const values: string[] = [];
  for (const raw of matchingHeaderValues(headers, key, true)) values.push(...headerStrings(raw));
  return values;
}

// 转发与调试采集使用相同的凭据判定，涵盖 Authorization、X-Goog-Api-Key 等带前缀的头。
export function isCredentialHeader(name: string): boolean {
  return /(?:^|-)(?:authorization|api-key|token|secret|cookie)$/i.test(name.trim());
}

const hopByHopHeaders = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

export function isHopByHopHeader(name: string): boolean {
  return hopByHopHeaders.has(name.trim().toLowerCase());
}

// RFC 9110 §7.6.1。先去掉当前连接声明的逐跳字段，再从其余下游头派生上游标识。
export function withoutConnectionHeaders<T>(headers: Record<string, T> = {}): Record<string, T> {
  const values = [...matchingHeaderValues(headers, 'connection', true)];
  if (!values.length) return headers;
  const excluded = new Set(['connection']);
  for (const raw of values) {
    for (const value of headerStrings(raw)) {
      for (const name of value.split(',')) excluded.add(name.trim().toLowerCase());
    }
  }
  return Object.fromEntries(Object.entries(headers).filter(([key]) => !excluded.has(key.trim().toLowerCase())));
}

export function getHeaderValue(
  headers: Record<string, unknown> | undefined,
  key: string,
  { trimNames = true, stopAtEmptyString = false } = {},
): string | null {
  for (const raw of matchingHeaderValues(headers, key, trimNames)) {
    const text = headerValueToString(raw);
    if (text || (stopAtEmptyString && typeof raw === 'string')) return text;
  }
  return null;
}

export function getResponseHeader(headers: HeaderSource, key: string): string | undefined {
  if (typeof headers.get === 'function') return asNonEmptyString(headers.get(key));
  return getHeaderValue(headers as Record<string, unknown>, key, { trimNames: false, stopAtEmptyString: true }) ?? undefined;
}

export function getInputHeader(headers: Record<string, unknown> | undefined, key: string): string | null {
  for (const raw of matchingHeaderValues(headers, key, false)) return headerValueToString(raw);
  return null;
}

export function getRawStringHeader(headers: Record<string, string>, key: string): string {
  for (const raw of matchingHeaderValues(headers, key, true)) return raw;
  return '';
}
