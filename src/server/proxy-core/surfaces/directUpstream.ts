import { fetch, type RequestInit } from 'undici';
import { hideCredentialEchoes } from '../../services/credentialDisplayText.js';
import { SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { parseJsonSafe } from '../../shared/values.js';
import { readRuntimeResponseText, type RuntimeResponse } from '../executors/types.js';
import { getObservedResponseMeta } from '../firstByteTimeout.js';
import type { DirectAttempt } from './sharedSurface.js';

// 回执有时把凭据的一部分写成 JSON 转义字符。仅在确实发生回显时改写正文。
export function maskDirectError(text: string, tokenValue: string) {
  const hide = hideCredentialEchoes(tokenValue);
  if (text.includes('\\')) {
    const parsed = parseJsonSafe(text);
    if (parsed !== null) {
      const json = JSON.stringify(parsed);
      const safe = hide(json);
      if (safe !== json) return safe;
    }
  }
  return hide(text);
}

// 在地址池、通道、告警和下游看到错误正文之前去掉上游回显的凭据。
export async function readDirectError(upstream: RuntimeResponse, tokenValue: string) {
  const text = await readRuntimeResponseText(upstream, { strict: true })
    .catch(() => `Unable to read upstream error (HTTP ${upstream.status})`);
  return maskDirectError(text, tokenValue);
}

// 请求可能已经计费。禁止跟随重定向，未拿到回执也不能换地址或通道重发。
export async function fetchDirectRequest(
  surface: DirectAttempt['surface'],
  url: string,
  init: RequestInit,
  tokenValue: string,
  dispatch: (url: string, init: RequestInit) => Promise<RuntimeResponse> = fetch,
) {
  let upstream;
  try {
    upstream = await dispatch(url, { ...init, redirect: 'error' });
  } catch (cause) {
    throw new SiteApiEndpointRequestError(surface === 'search' ? 'network error' : 'network failure', { addressIndependent: true, cause });
  }
  // 普通查询沿用 HTTP 错误回退策略。媒体任务即使返回 5xx，也可能已经创建或删除。
  const media = surface === 'images' || surface === 'videos';
  const meta = getObservedResponseMeta(upstream);
  if (meta?.timedOutBeforeFirstByte || (media && (upstream.status === 408 || upstream.status >= 500))) {
    const text = await readDirectError(upstream, tokenValue);
    throw new SiteApiEndpointRequestError(text || `HTTP ${upstream.status}`, {
      status: upstream.status, rawErrText: text, addressIndependent: true,
      firstByteLatencyMs: meta?.firstByteLatencyMs, attemptTimedOut: meta?.timedOutBeforeFirstByte,
    });
  }
  return upstream;
}
