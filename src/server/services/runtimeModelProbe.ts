import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { resolveOpenRouterApiUrl } from './platforms/openrouterUrl.js';
import { withTimeout } from '../shared/async.js';
import { isConversationModel } from '../shared/conversationModel.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { buildOauthProviderHeaders } from './oauth/service.js';
import { resolveChannelProxyUrl, withSiteRecordProxyRequestInit } from './siteProxy.js';
import { readRuntimeResponseText } from '../proxy-core/executors/types.js';
import { dispatchRuntimeRequest } from '../proxy-core/executors/runtimeExecutor.js';
import { buildUpstreamEndpointRequest } from './upstreamRequestBuilder.js';
import { resolveUpstreamEndpointCandidates } from './upstreamEndpointDerivation.js';
import { type UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { executeEndpointFlow, type BuiltEndpointRequest } from '../proxy-core/orchestration/endpointFlow.js';
import type { schema } from '../db/index.js';

export type RuntimeModelProbeStatus = 'supported' | 'unsupported' | 'inconclusive' | 'skipped';

export type RuntimeModelProbeResult = {
  status: RuntimeModelProbeStatus;
  latencyMs: number | null;
  reason: string;
};

const DEFINITE_UNSUPPORTED_PATTERNS = [
  /no such model/i,
  /unknown model/i,
  /unsupported model/i,
  /invalid model/i,
  /model[^]{0,80}(does not exist|not found|not available|unavailable|unsupported|invalid|disabled)/i,
  /(does not exist|not found|not available|unavailable|unsupported|invalid|disabled)[^]{0,40}model/i,
  /模型[^]{0,40}(不存在|不可用|不支持|无效|禁用|未开通|未开放)/,
  /(不存在|不可用|不支持|无效|禁用)[^]{0,20}模型/,
  /model[^]{0,80}(access denied|permission|forbidden|not allowed)/i,
  /模型[^]{0,40}(无权限|未授权|禁止访问)/,
];

function classifyUnsupportedFailure(status: number, rawErrorText: string): boolean {
  if (![400, 403, 404, 422].includes(status)) return false;
  const normalized = rawErrorText.trim();
  if (!normalized) return false;
  return DEFINITE_UNSUPPORTED_PATTERNS.some((pattern) => pattern.test(normalized));
}

function buildProbeBody(modelName: string): Record<string, unknown> {
  return {
    model: modelName,
    messages: [
      {
        role: 'user',
        content: 'Reply with OK.',
      },
    ],
    max_tokens: 8,
    stream: false,
  };
}

function resolveRemainingTimeoutMs(deadlineAtMs: number, timeoutLabel: string): number {
  const remainingMs = deadlineAtMs - Date.now();
  if (remainingMs <= 0) {
    throw new Error(timeoutLabel);
  }
  return remainingMs;
}

export async function probeRuntimeModel(input: {
  site: typeof schema.sites.$inferSelect;
  account: typeof schema.accounts.$inferSelect;
  modelName: string;
  timeoutMs: number;
  tokenValue?: string | null;
}): Promise<RuntimeModelProbeResult> {
  if (!isConversationModel(input.modelName)) {
    return {
      status: 'skipped',
      latencyMs: null,
      reason: '已跳过非对话模型探测',
    };
  }

  const oauth = getOauthInfoFromAccount(input.account);
  const tokenValue = (input.tokenValue || (oauth ? input.account.accessToken : input.account.apiToken))?.trim();
  if (!tokenValue || (usesManagementKey(input.site.platform) && tokenValue === input.account.accessToken.trim())) {
    return {
      status: 'inconclusive',
      latencyMs: null,
      reason: '缺少用于探测的凭据',
    };
  }

  const startedAt = Date.now();
  const deadlineAtMs = startedAt + Math.max(1, input.timeoutMs);
  try {
    const siteUrl = resolveOpenRouterApiUrl(input.site.platform, input.site.url);
    const endpointCandidates = await withTimeout(
      () => resolveUpstreamEndpointCandidates(
        {
          site: input.site,
          account: input.account,
        },
        input.modelName,
        'openai',
        input.modelName,
      ),
      resolveRemainingTimeoutMs(
        deadlineAtMs,
        `解析模型探测端点超时（${Math.round(input.timeoutMs / 1000)}s）`,
      ),
      `解析模型探测端点超时（${Math.round(input.timeoutMs / 1000)}s）`, { unref: true },
    );
    if (endpointCandidates.length <= 0) {
      return {
        status: 'inconclusive',
        latencyMs: Date.now() - startedAt,
        reason: '没有兼容的模型探测端点',
      };
    }

    const providerHeaders = buildOauthProviderHeaders({
      account: input.account,
      downstreamHeaders: {},
    });
    const openaiBody = buildProbeBody(input.modelName);
    const channelProxyUrl = resolveChannelProxyUrl(input.site, input.account.extraConfig);
    const abortController = new AbortController();
    const remainingExecutionTimeoutMs = resolveRemainingTimeoutMs(
      deadlineAtMs,
      `模型探测超时（${Math.round(input.timeoutMs / 1000)}s）`,
    );
    const abortTimer = setTimeout(() => {
      abortController.abort(new Error(`模型探测超时（${Math.round(input.timeoutMs / 1000)}s）`));
    }, remainingExecutionTimeoutMs);
    abortTimer.unref();

    const buildRequest = (endpoint: UpstreamEndpoint): BuiltEndpointRequest => {
      const request = buildUpstreamEndpointRequest({
        endpoint,
        modelName: input.modelName,
        stream: false,
        tokenValue,
        oauthProvider: oauth?.provider,
        oauthProjectId: oauth?.projectId,
        siteId: input.site.id,
        sitePlatform: input.site.platform,
        siteUrl,
        openaiBody,
        downstreamFormat: 'openai',
        downstreamHeaders: {},
        providerHeaders,
      });
      return {
        endpoint,
        path: request.path,
        headers: request.headers,
        body: request.body,
        runtime: request.runtime,
      };
    };
    const dispatchRequest = async (
      request: BuiltEndpointRequest,
      targetUrl: string,
    ) => (
      dispatchRuntimeRequest({
        siteUrl,
        targetUrl,
        request,
        buildInit: (_requestUrl, requestForFetch) => withSiteRecordProxyRequestInit(
          input.site,
          {
            method: 'POST',
            headers: requestForFetch.headers,
            body: JSON.stringify(requestForFetch.body),
            signal: abortController.signal,
          },
          channelProxyUrl,
        ),
      })
    );

    let result: Awaited<ReturnType<typeof executeEndpointFlow>>;
    try {
      result = await executeEndpointFlow({
        siteUrl,
        proxyUrl: channelProxyUrl,
        endpointCandidates,
        buildRequest,
        dispatchRequest,
      });
    } finally {
      clearTimeout(abortTimer);
    }
    const latencyMs = Date.now() - startedAt;

    if (result.ok) {
      await readRuntimeResponseText(result.upstream, { strict: true }).catch((error) => {
        console.warn('[runtime-model-probe] 读取探测成功响应的正文失败', error);
      });
      return {
        status: 'supported',
        latencyMs,
        reason: '探测成功',
      };
    }

    const rawErrorText = (result.rawErrText || result.errText).trim();
    return {
      status: classifyUnsupportedFailure(result.status, rawErrorText) ? 'unsupported' : 'inconclusive',
      latencyMs,
      reason: rawErrorText || `探测失败（HTTP ${result.status}）`,
    };
  } catch (error) {
    return {
      status: 'inconclusive',
      latencyMs: Date.now() - startedAt,
      reason: error instanceof Error ? error.message : '探测失败',
    };
  }
}
