import type { FastifyReply, FastifyRequest } from 'fastify';
import { getProxyAuthContext } from '../../middleware/auth.js';
import type { DownstreamRoutingPolicy } from '../../services/downstreamPolicyTypes.js';
import { getProxyMaxChannelRetries } from '../../services/proxyChannelRetry.js';
import { safeUpdateSurfaceProxyDebugSelection, startSurfaceProxyDebugTrace } from '../../services/proxyDebugTraceRuntime.js';
import { getTesterForcedChannelId, selectProxyChannelForAttempt } from '../channelSelection.js';
import type { DownstreamClientContext } from '../downstreamClientContext.js';
import { handleUnavailableConversationChannel, type ConversationFailure } from './conversationFailure.js';
import { buildSurfaceStickySessionKey, createSurfaceFailureToolkit } from './sharedSurface.js';
import { createSurfaceDebugFinalizers } from './surfaceRequestContext.js';

export async function startConversationRouting(input: {
  request: FastifyRequest;
  downstreamResponse?: FastifyReply['raw'];
  warningScope: 'chat' | 'responses';
  downstreamPath: string;
  requestedModel: string;
  isStream: boolean;
  requestStartedAtMs: number;
  clientContext: DownstreamClientContext;
  downstreamPolicy: DownstreamRoutingPolicy;
  debugHeaders?: Record<string, unknown>;
  debugBody: unknown;
}) {
  const { request, requestedModel, downstreamPolicy, downstreamPath, clientContext, warningScope } = input;
  const forcedChannelId = getTesterForcedChannelId({ headers: request.headers, clientIp: request.ip });
  const downstreamApiKeyId = getProxyAuthContext(request)?.keyId ?? null;
  const maxRetries = getProxyMaxChannelRetries();
  const failureToolkit = createSurfaceFailureToolkit({
    downstreamResponse: input.downstreamResponse, warningScope, downstreamPath, maxRetries, clientContext, downstreamApiKeyId,
  });
  const stickySessionKey = buildSurfaceStickySessionKey({ clientContext, requestedModel, downstreamPath, downstreamApiKeyId });
  const debugTrace = await startSurfaceProxyDebugTrace({
    downstreamPath,
    clientKind: clientContext.clientKind,
    sessionId: clientContext.sessionId || null,
    traceHint: clientContext.traceHint || null,
    requestedModel,
    downstreamApiKeyId,
    requestHeaders: input.debugHeaders ?? request.headers,
    requestBody: input.debugBody,
  });
  const finalizers = createSurfaceDebugFinalizers(debugTrace);
  const excludeChannelIds: number[] = [];

  async function selectChannel(attempt: {
    retryCount: number;
    previous?: ConversationFailure | null;
    unloggedAttempts?: number;
  }) {
    const { selected, stickyPreferredChannelId } = await selectProxyChannelForAttempt({
      requestedModel, downstreamPolicy, excludeChannelIds, retryCount: attempt.retryCount, stickySessionKey, forcedChannelId,
    });
    // Responses 可能沿用 WebSocket 的发送记录，换账号或通道后不能记在新通道上。
    failureToolkit.dispatchTrace.selectChannel(selected);

    if (!selected) {
      const failure = await handleUnavailableConversationChannel({
        ...attempt, warningScope, modelRequested: requestedModel, downstreamPath,
        requestStartedAtMs: input.requestStartedAtMs, isStream: input.isStream, clientContext,
        downstreamApiKeyId, forcedChannelId, protocolRouting: downstreamPolicy.protocolRouting,
      });
      await finalizers.finalizeDebugFailure(failure.status, failure.payload, failure.upstreamPath ?? null);
      return { failure };
    }

    excludeChannelIds.push(selected.channel.id);
    await safeUpdateSurfaceProxyDebugSelection(debugTrace, {
      stickySessionKey,
      stickyHitChannelId: stickyPreferredChannelId === selected.channel.id ? stickyPreferredChannelId : null,
      selectedChannelId: selected.channel.id,
      selectedRouteId: selected.channel.routeId,
      selectedAccountId: selected.account.id,
      selectedSiteId: selected.site.id,
      selectedSitePlatform: selected.site.platform,
    });
    return { selected, stickyPreferredChannelId, modelName: selected.actualModel || requestedModel };
  }

  return { forcedChannelId, maxRetries, failureToolkit, stickySessionKey, debugTrace, ...finalizers, selectChannel };
}
