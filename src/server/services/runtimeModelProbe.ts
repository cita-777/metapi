import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { OpenRouterUrlError, resolveOpenRouterApiUrl } from './platforms/openrouterUrl.js';
import { awaitRequestOperation } from '../proxy-core/logicalRequestLifecycle.js';
import { isConversationModel } from '../shared/conversationModel.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { buildOauthProviderHeaders } from './oauth/providerHeaders.js';
import { resolveChannelProxyUrl, withSiteRecordProxyRequestInit, type SiteProxyConfigLike } from './siteProxy.js';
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
  failure?: 'cancelled' | 'timeout' | 'upstream' | 'infrastructure';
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

export async function probeRuntimeModel(input: {
  site: SiteProxyConfigLike & Pick<typeof schema.sites.$inferSelect, 'id' | 'url' | 'platform' | 'apiKey'>;
  account: Pick<typeof schema.accounts.$inferSelect,
    'id' | 'accessToken' | 'apiToken' | 'extraConfig' | 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId'
  >;
  modelName: string;
  timeoutMs: number;
  tokenValue?: string | null;
  signal?: AbortSignal;
  strictBodyCompletion?: boolean;
  singleAttempt?: boolean;
  beforeRequest?: () => Promise<boolean>;
}): Promise<RuntimeModelProbeResult> {
  if (input.signal?.aborted) {
    return { status: 'inconclusive', failure: 'cancelled', latencyMs: null, reason: '模型探测已取消' };
  }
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
  const budgetMs = Math.max(1, input.timeoutMs);
  const deadline = new AbortController();
  const signal = input.signal ? AbortSignal.any([input.signal, deadline.signal]) : deadline.signal;
  const timeout = new Error(`模型探测超时（${Math.round(input.timeoutMs / 1000)}s）`);
  const timer = setTimeout(() => deadline.abort(timeout), budgetMs);
  timer.unref();
  const checkDeadline = () => {
    if (Date.now() - startedAt >= budgetMs) deadline.abort(timeout);
    signal.throwIfAborted();
  };
  try {
    const siteUrl = resolveOpenRouterApiUrl(input.site.platform, input.site.url);
    // 目录查询由多个调用方共享，只取消本次等待。实际模型请求必须等到底层收尾。
    const endpointCandidates = await awaitRequestOperation(
      () => resolveUpstreamEndpointCandidates(
        {
          site: input.site,
          account: input.account,
        },
        input.modelName,
        'openai',
        input.modelName,
      ),
      signal,
    );
    checkDeadline();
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
    const buildRequest = (endpoint: UpstreamEndpoint): BuiltEndpointRequest => {
      signal.throwIfAborted();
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
    ) => {
      const response = await dispatchRuntimeRequest({
        siteUrl,
        targetUrl,
        request,
        signal,
        buildInit: (_requestUrl, requestForFetch) => withSiteRecordProxyRequestInit(
          input.site,
          {
            method: 'POST',
            ...(input.singleAttempt && { redirect: 'error' }),
            headers: requestForFetch.headers,
            body: JSON.stringify(requestForFetch.body),
            signal,
          },
          channelProxyUrl,
        ),
      });
      if (signal.aborted) {
        await response.body?.cancel().catch(() => undefined);
        signal.throwIfAborted();
      }
      return response;
    };

    // 等候共享目录时账号可能已停用或换了凭据，发出模型请求前再核对一次。
    if (input.beforeRequest) {
      let eligible: boolean;
      try {
        eligible = await input.beforeRequest();
      } catch {
        // 资格查询失败意味着无法继续派发，即使等待期间单项时限已过。
        return { status: 'inconclusive', failure: 'infrastructure', latencyMs: null, reason: '无法核实模型探测条件' };
      }
      checkDeadline();
      if (!eligible) return { status: 'skipped', latencyMs: null, reason: '模型探测条件已变更' };
    }
    const result = await executeEndpointFlow({
      siteUrl,
      proxyUrl: channelProxyUrl,
      // 手动站点探测可能已经在上游产生用量，首字节超时也不能换协议重发。
      disableCrossProtocolFallback: input.singleAttempt,
      endpointCandidates,
      buildRequest,
      dispatchRequest,
    });
    const latencyMs = Date.now() - startedAt;

    if (result.ok) {
      // 站点探测在收到成功响应的首块后已判定支持，后续断流或慢读不能新增禁用记录。
      if (!input.strictBodyCompletion) clearTimeout(timer);
      try {
        await readRuntimeResponseText(result.upstream, { strict: true });
      } catch (error) {
        if (input.strictBodyCompletion) throw error;
      }
      signal.throwIfAborted();
      return {
        status: 'supported',
        latencyMs,
        reason: '探测成功',
      };
    }

    signal.throwIfAborted();
    const rawErrorText = (result.rawErrText || result.errText).trim();
    return {
      status: classifyUnsupportedFailure(result.status, rawErrorText) ? 'unsupported' : 'inconclusive',
      latencyMs,
      reason: `探测失败（HTTP ${result.status}）`,
    };
  } catch (error) {
    const latencyMs = Date.now() - startedAt;
    if (signal.aborted) {
      return signal.reason === timeout
        ? { status: 'inconclusive', failure: 'timeout', latencyMs, reason: timeout.message }
        : { status: 'inconclusive', failure: 'cancelled', latencyMs, reason: '模型探测已取消' };
    }
    return {
      status: 'inconclusive',
      failure: 'upstream',
      latencyMs,
      reason: error instanceof OpenRouterUrlError ? error.message : '探测失败',
    };
  } finally {
    clearTimeout(timer);
  }
}
