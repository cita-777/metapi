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
