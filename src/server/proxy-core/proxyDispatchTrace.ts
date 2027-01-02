import { fetch } from 'undici';
import {
  classifyProxyEndpoint,
  type ProxyDispatch,
  type ProxyProtocolObservation,
  type ProxyRetryReason,
  type RequestBodyMode,
  type ProxyTransport,
  type StreamEndReason,
} from '../../shared/proxyLogMeta.js';

/** 仅在真正提交模型请求时追加。写一条尝试日志就取走这一段，后续回退独立计数。 */
export class ProxyDispatchTrace {
  private dispatches: ProxyDispatch[] = [];
  private source?: { channelId: number; accountId: number };

  /** WebSocket 转 HTTP 会重新选路。只有同一通道、同一实际账户才能沿用尚未记账的发送。 */
  selectChannel(selected: { channel: { id: number }; account: { id: number } } | null) {
    if (this.source && (this.source.channelId !== selected?.channel.id || this.source.accountId !== selected?.account.id)) {
      this.dispatches = [];
    }
    this.source = selected ? { channelId: selected.channel.id, accountId: selected.account.id } : undefined;
  }

  private append(path: string, transport: ProxyTransport, reason?: ProxyRetryReason, requestBody?: RequestBodyMode) {
    const endpoint = classifyProxyEndpoint(path)?.endpoint;
    if (!endpoint) return;
    const previous = this.dispatches.at(-1);
    const retryReason = previous && (reason ?? (
      previous.transport === 'websocket' && transport !== 'websocket' ? 'transport'
        : previous.endpoint !== endpoint ? 'endpoint' : 'address'
    ));
    const mode = reason === 'oauth_refresh'
      ? requestBody ?? previous?.requestBody
      : reason && (requestBody || previous?.requestBody) ? 'retry' : requestBody;
    const entry = { endpoint, transport, retryReason, ...(mode ? { requestBody: mode } : {}) };
    this.dispatches.push(entry);
    return entry;
  }

  async http<T extends { headers: { get(name: string): string | null } }>(
    path: string,
    send: () => Promise<T>,
    reason?: ProxyRetryReason,
    requestBody?: RequestBodyMode,
  ): Promise<T> {
    const entry = this.append(path, 'http', reason, requestBody);
    const response = await send();
    if (entry && response.headers.get('content-type')?.toLowerCase().includes('text/event-stream')) {
      entry.transport = 'sse';
    }
    return response;
  }

  fetch(path: string, url: string, init: Parameters<typeof fetch>[1], reason?: ProxyRetryReason, requestBody?: RequestBodyMode) {
    if (init?.signal?.aborted) return fetch(url, init);
    return this.http(path, () => fetch(url, init), reason, requestBody);
  }

  markSse() {
    const last = this.dispatches.at(-1);
    if (last?.transport === 'http') last.transport = 'sse';
  }

  websocket(path: string, reason?: ProxyRetryReason, requestBody?: RequestBodyMode) {
    this.append(path, 'websocket', reason, requestBody);
  }

  take(path: string, transport: ProxyTransport, end: StreamEndReason | null): ProxyProtocolObservation | undefined {
    const dispatches = this.dispatches;
    this.dispatches = [];
    const downstreamProtocol = classifyProxyEndpoint(path)?.protocol;
    if (!downstreamProtocol) return;
    return {
      downstreamProtocol, downstreamTransport: transport, dispatches,
      streamEndReason: transport !== 'http' || dispatches.some((entry) => entry.transport !== 'http') ? end : null,
    };
  }
}
