import { fetch, Headers, type Response } from 'undici';
import type { SiteProxyConfigLike } from '../siteProxy.js';
import { stripTrailingSlashes } from '../urlNormalization.js';
import type { CheckinReply } from './catalogue.js';

export type PresetRequestInput = {
  site: { url: string } & SiteProxyConfigLike;
  accessToken: string | null | undefined;
  accountProxyUrl?: string | null;
};

const REQUEST_TIMEOUT_MS = 5_000;
const MAX_REPLY_BYTES = 64 * 1024;

const PROTECTED_HEADERS = [
  'host', 'forwarded', 'proxy-authorization',
  'x-real-host', 'x-original-host', 'x-original-url', 'x-original-uri', 'x-rewrite-url',
  'x-method-override', 'x-http-method', 'x-http-method-override', 'x-original-method',
  'connection', 'transfer-encoding', 'content-length', 'expect', 'upgrade',
];

/** Accept only a configured HTTP(S) origin and its path prefix. */
export function parseSiteUrl(value: string): URL | null {
  const raw = value.trim();
  const authority = /^https?:\/\/([^/?#]+)/i.exec(raw)?.[1];
  if (!authority || authority.includes('@') || /[\\\x00-\x20\x7f]/.test(raw)) return null;

  const url = URL.parse(raw);
  if (!url || url.username || url.password) return null;
  url.search = '';
  url.hash = '';
  return url;
}

export type TransportReply = CheckinReply & {
  refusal?: 'auth' | 'blocked' | 'temporary_failure';
};

export function normalizeSessionToken(value: string | null | undefined): string | null {
  const token = value?.trim().replace(/^bearer\s+/i, '');
  return token && /^[A-Za-z0-9._~+/-]+=*$/.test(token) ? token : null;
}

/** Inspect only explicit challenge/auth signals; ordinary 403s are not WAF blocks. */
function classifyReply(status: number, text: string, body: unknown, challenge: boolean): TransportReply['refusal'] {
  if (challenge || /\/cdn-cgi\/challenge-platform\/|\b(?:cf-chl-|_cf_chl_opt|__cf_chl)|cloudflare[ _-]+(?:challenge|captcha)|"code"\s*:\s*"(?:WAF_BLOCKED|CHALLENGE_REQUIRED)"/i.test(text)) return 'blocked';
  if (status === 429 || status >= 500) return 'temporary_failure';
  if (status === 401) return 'auth';
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    const record = body as Record<string, unknown>;
    if (record.code === 401 || record.status === 401) return 'auth';
    const message = [record.message, record.error, record.reason, record.code].filter((value) => typeof value === 'string').join(' ').replace(/_/g, ' ');
    if ((status === 403 || record.code !== 0) && /\bunauthorized\b|\bunauthenticated\b|\b(?:invalid|expired|missing) (?:access |session )?token\b|\b(?:session|token) expired\b|\b(?:authentication|login) required\b|未登录|请先登录|登录已过期|令牌已失效/i.test(message)) return 'auth';
  }
  return undefined;
}

/** Bound every response, including diagnostic HTML. Raw text never leaves the transport. */
async function readReply(response: Response): Promise<TransportReply> {
  const status = response.status;
  // These routes cannot match; a redirect is never followed, even on the same origin.
  if (status === 404 || status === 405 || (status >= 300 && status < 400)) {
    await response.body?.cancel();
    return { status, body: null };
  }
  const challenge = response.headers.get('cf-mitigated') === 'challenge';
  const mediaType = response.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
  const isJson = mediaType === 'application/json' || mediaType?.endsWith('+json');
  if (!response.body) return { status, body: null, refusal: classifyReply(status, '', null, challenge) };
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REPLY_BYTES) throw new Error('reply limit');
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    let body: unknown = null;
    let malformedJson = false;
    if (isJson) {
      try { body = JSON.parse(text); } catch { malformedJson = true; }
    }
    const refusal = classifyReply(status, text, body, challenge)
      ?? (malformedJson ? 'temporary_failure' : undefined);
    return { status, body, refusal };
  } catch {
    await reader.cancel().catch(() => {});
    return { status, body: null, refusal: classifyReply(status, text, null, challenge) ?? 'temporary_failure' };
  } finally {
    reader.releaseLock();
  }
}

/** Send one catalogue request without following redirects or changing account identity. */
export async function requestPreset(
  input: PresetRequestInput,
  siteUrl: URL,
  token: string,
  method: 'GET' | 'POST',
  path: `/${string}`,
): Promise<TransportReply> {
  const url = new URL(siteUrl);
  // Append a catalogue path to the configured prefix without re-resolving the origin.
  url.pathname = `${stripTrailingSlashes(siteUrl.pathname)}${path}`;
  const { withSiteRecordProxyRequestInit } = await import('../siteProxy.js');
  const init = withSiteRecordProxyRequestInit(input.site, {
    method,
    headers: { accept: 'application/json' },
    redirect: 'manual',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  }, input.accountProxyUrl);
  const headers = new Headers(init.headers);
  for (const name of PROTECTED_HEADERS) headers.delete(name);
  for (const name of Array.from(headers.keys())) {
    if (name.startsWith('x-forwarded-')) headers.delete(name);
  }
  // Site custom headers may override normal headers, but not the account identity.
  headers.set('authorization', `Bearer ${token}`);
  const response = await fetch(url, { ...init, headers });
  return readReply(response);
}

