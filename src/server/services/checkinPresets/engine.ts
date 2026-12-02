import { fetch, Headers, type Response } from 'undici';
import type { SiteProxyConfigLike } from '../siteProxy.js';
import { stripTrailingSlashes } from '../urlNormalization.js';
import {
  checkinMessages,
  findCheckinPreset,
  isCheckinHttpSuccess,
  type CheckinReply,
  type CheckinRunResult,
} from './catalogue.js';

export type RunPresetCheckinInput = {
  presetId: string;
  platform: string;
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
function parseSiteUrl(value: string): URL | null {
  const raw = value.trim();
  const authority = /^https?:\/\/([^/?#]+)/i.exec(raw)?.[1];
  if (!authority || authority.includes('@') || /[\\\x00-\x20\x7f]/.test(raw)) return null;

  const url = URL.parse(raw);
  if (!url || url.username || url.password) return null;
  url.search = '';
  url.hash = '';
  return url;
}

/** Read a bounded JSON body without exposing upstream response text in errors. */
async function readReplyBody(response: Response, allowConflict: boolean): Promise<unknown> {
  const mediaType = response.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase();
  if ((!isCheckinHttpSuccess(response.status) && !(allowConflict && response.status === 409))
    || !(mediaType === 'application/json' || mediaType?.endsWith('+json'))) {
    await response.body?.cancel();
    return null;
  }
  if (!response.body) return null;

  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let size = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REPLY_BYTES) {
        await reader.cancel();
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode()) as unknown;
  } catch {
    await reader.cancel().catch(() => {});
    return null;
  } finally {
    reader.releaseLock();
  }
}

/** Send one catalogue request without following redirects or changing account identity. */
async function requestPreset(
  input: RunPresetCheckinInput,
  siteUrl: URL,
  token: string,
  method: 'GET' | 'POST',
  path: `/${string}`,
): Promise<CheckinReply> {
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
  // Only claim replies may carry a documented conflict; each preset must verify it.
  return { status: response.status, body: await readReplyBody(response, method === 'POST') };
}

/** Read status and send at most one daily claim if the preset recognizes it as claimable. */
export async function runPresetCheckin(input: RunPresetCheckinInput): Promise<CheckinRunResult> {
  const preset = findCheckinPreset(input.presetId, input.platform);
  if (!preset) return { kind: 'failed', message: '签到预设不存在或不适用于此站点平台' };

  const siteUrl = parseSiteUrl(input.site.url);
  if (!siteUrl) return { kind: 'failed', message: '签到站点地址无效' };

  const token = input.accessToken?.trim().replace(/^bearer\s+/i, '');
  if (!token || !/^[A-Za-z0-9._~+/-]+=*$/.test(token)) {
    return { kind: 'failed', message: '缺少有效的签到访问令牌' };
  }

  try {
    const status = preset.matchStatus(await requestPreset(input, siteUrl, token, 'GET', preset.statusPath));
    if (!status) return { kind: 'failed', message: '签到状态响应与预设不匹配' };
    if (status.kind === 'claimed') {
      return { kind: 'already_claimed', message: checkinMessages.already_claimed };
    }
    if (status.kind !== 'claimable') {
      return { kind: status.kind, message: checkinMessages[status.kind] };
    }
    if (preset.automationMode === 'recognize_only') {
      return { kind: 'manual_verification_required', message: checkinMessages.manual_verification_required };
    }
    const claim = await requestPreset(input, siteUrl, token, 'POST', preset.claimPath);
    return preset.interpretClaim(claim);
  } catch {
    return { kind: 'failed', message: '签到请求失败' };
  }
}
