import { buildOauthProviderHeaders } from '../../services/oauth/providerHeaders.js';
import { safeFinalizeSurfaceProxyDebugTrace } from '../../services/proxyDebugTraceRuntime.js';

export function buildSurfaceProviderHeaders(
  account: Parameters<typeof buildOauthProviderHeaders>[0]['account'],
  downstreamHeaders: Record<string, unknown>,
) {
  return buildOauthProviderHeaders({ account, downstreamHeaders });
}

export function createSurfaceDebugFinalizers(trace: Parameters<typeof safeFinalizeSurfaceProxyDebugTrace>[0]) {
  return {
    finalizeDebugFailure(
      status: number,
      payload: unknown,
      upstreamPath: string | null = null,
      responseHeaders: Record<string, unknown> | null = { 'content-type': 'application/json' },
    ) {
      return safeFinalizeSurfaceProxyDebugTrace(trace, {
        finalStatus: 'failed',
        finalHttpStatus: status,
        finalUpstreamPath: upstreamPath,
        finalResponseHeaders: responseHeaders,
        finalResponseBody: payload,
      });
    },
    finalizeDebugSuccess(status: number, upstreamPath: string | null, headers: Record<string, unknown> | null, body: unknown) {
      return safeFinalizeSurfaceProxyDebugTrace(trace, {
        finalStatus: 'success',
        finalHttpStatus: status,
        finalUpstreamPath: upstreamPath,
        finalResponseHeaders: headers,
        finalResponseBody: body,
      });
    },
  };
}
