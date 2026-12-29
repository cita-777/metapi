import { fetch, type RequestInit } from 'undici';
import { hideCredentialEchoes } from '../../services/credentialDisplayText.js';
import { SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { readRuntimeResponseText, type RuntimeResponse } from '../executors/types.js';
import { getObservedResponseMeta } from '../firstByteTimeout.js';

export async function readDirectError(upstream: RuntimeResponse, tokenValue: string) {
  const text = await readRuntimeResponseText(upstream, { strict: true })
    .catch(() => `Unable to read upstream error (HTTP ${upstream.status})`);
  return hideCredentialEchoes(tokenValue)(text);
}

// 图片和视频写入可能已经生效。禁止跟随重定向，回执不明时也不能换地址或通道重发。
export async function fetchMediaMutation(
  url: string,
  init: RequestInit,
  tokenValue: string,
  dispatch: (url: string, init: RequestInit) => Promise<RuntimeResponse> = fetch,
) {
  let upstream;
  try {
    upstream = await dispatch(url, { ...init, redirect: 'error' });
  } catch (cause) {
    throw new SiteApiEndpointRequestError('network failure', { addressIndependent: true, cause });
  }
  if (upstream.status === 408 || upstream.status >= 500) {
    const text = await readDirectError(upstream, tokenValue);
    const meta = getObservedResponseMeta(upstream);
    throw new SiteApiEndpointRequestError(text || `HTTP ${upstream.status}`, {
      status: upstream.status, rawErrText: text, addressIndependent: true,
      firstByteLatencyMs: meta?.firstByteLatencyMs, attemptTimedOut: meta?.timedOutBeforeFirstByte,
    });
  }
  return upstream;
}
