import { fetch, type RequestInit } from 'undici';
import type { ProxyResourceOwner } from '../../middleware/auth.js';
import { shouldRetryProxyRequest } from '../../services/proxyRetryPolicy.js';
import { resolveProxyVideoTaskSite, saveProxyVideoTask, type ProxyVideoTaskRecord } from '../../services/proxyVideoTaskStore.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { withSiteProxyRequestInit } from '../../services/siteProxy.js';
import type { RuntimeResponse } from '../executors/types.js';
import { buildUpstreamUrl } from '../orchestration/upstreamRequest.js';
import { readDirectError, type DirectAttempt } from './sharedSurface.js';

// 创建和删除都可能已在上游生效。没有明确回执时，地址池和通道都不能重发。
export async function fetchVideoMutation(url: string, init: RequestInit, tokenValue: string) {
  let upstream;
  try {
    upstream = await fetch(url, { ...init, redirect: 'error' });
  } catch (cause) {
    throw new SiteApiEndpointRequestError('network failure', { addressIndependent: true, cause });
  }
  if (upstream.status === 408 || upstream.status >= 500) {
    const text = await readDirectError(upstream, tokenValue);
    throw new SiteApiEndpointRequestError(text || `HTTP ${upstream.status}`, {
      status: upstream.status, rawErrText: text, addressIndependent: true,
    });
  }
  return upstream;
}

export async function mapVideoTask(
  owner: ProxyResourceOwner,
  data: Record<string, unknown>,
  upstreamVideoId: string,
  attempt: DirectAttempt,
  baseUrl: string,
  upstream: RuntimeResponse,
) {
  const { selected, requestedModel, modelName } = attempt;
  try {
    const mapping = await saveProxyVideoTask({
      ...owner, upstreamVideoId, siteUrl: baseUrl, tokenValue: selected.tokenValue, requestedModel, actualModel: modelName,
      channelId: selected.channel.id, accountId: selected.account.id, statusSnapshot: data,
      upstreamResponseMeta: { contentType: upstream.headers.get('content-type') || 'application/json' },
      lastUpstreamStatus: upstream.status,
    });
    return { ...data, id: mapping.publicId };
  } catch {
    // 数据库错误可能包含待写入的上游凭据。
    throw new Error('Failed to store upstream video task');
  }
}

export async function requestMappedVideoTaskUpstream(
  mapping: ProxyVideoTaskRecord,
  method: 'GET' | 'DELETE',
) {
  const buildRequest = async (baseUrl: string) => {
    const targetUrl = buildUpstreamUrl(baseUrl, `/v1/videos/${encodeURIComponent(mapping.upstreamVideoId)}`);
    const init = await withSiteProxyRequestInit(targetUrl, {
      method,
      headers: {
        Authorization: `Bearer ${mapping.tokenValue}`,
      },
    });
    const upstream = method === 'DELETE'
      ? await fetchVideoMutation(targetUrl, init, mapping.tokenValue)
      : await fetch(targetUrl, init);
    if (upstream.ok) return { upstream };
    const errorText = await readDirectError(upstream, mapping.tokenValue);
    const message = errorText || `HTTP ${upstream.status}`;
    if (shouldRetryProxyRequest(upstream.status, message)) {
      throw new SiteApiEndpointRequestError(message, { status: upstream.status, rawErrText: errorText });
    }
    return { upstream, errorText };
  };

  const site = await resolveProxyVideoTaskSite(mapping.accountId);
  if (site) {
    return runWithSiteApiEndpointPool(site, (target) => buildRequest(target.baseUrl));
  }

  return buildRequest(mapping.siteUrl);
}
