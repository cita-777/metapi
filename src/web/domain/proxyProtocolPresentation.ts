import type {
  ProxyProtocol, ProxyProtocolLog, ProxyRetryReason, ProxyTransport, RequestBodyMode, StreamEndReason,
} from '../../shared/proxyLogMeta.js';

export const protocolLabels: Record<ProxyProtocol, string> = {
  chat: 'Chat Completions', messages: 'Messages', responses: 'Responses', gemini: 'Gemini',
  completions: 'Completions', embeddings: 'Embeddings', images: 'Images', search: 'Search', rerank: 'Rerank', videos: 'Videos',
};
const transportLabels: Record<ProxyTransport, string> = { http: 'HTTP', sse: 'SSE', websocket: 'WebSocket' };
const retryLabels: Record<ProxyRetryReason, string> = {
  body: '调整请求字段', headers: '调整请求头', media_type: '调整内容类型',
  oauth_refresh: '刷新凭据', previous_response: '移除失效的会话引用', compact: '改用标准接口',
  transport: '切换传输方式', endpoint: '切换接口', address: '切换上游地址', capacity: '上游繁忙',
};
const bodyLabels: Record<RequestBodyMode, string> = {
  original: '请求原样', model: '仅改模型', credentials: '已处理（账户凭据）', protocol: '已处理（协议转换）',
  stream: '已处理（流式转换）', session: '已处理（会话要求）', policy: '已处理（改写规则或站点要求）',
  files: '已处理（文件解析）', source: '已处理（原文不可用）', modified: '已处理（正文变更）', retry: '已处理（兼容重发）',
};
const endLabels: Record<StreamEndReason, string> = {
  completed: '正常结束', upstream_error: '上游异常', client_abort: '客户端取消', timeout: '请求超时',
};

export function protocolMarkers(protocol?: ProxyProtocolLog): string[] {
  if (!protocol) return [];
  const markers = [];
  if (protocol.converted) markers.push('已转换');
  if (protocol.dispatchCount > 1) markers.push(`发送 ${protocol.dispatchCount} 次`);
  return markers;
}

export function protocolFacts(protocol?: ProxyProtocolLog) {
  if (!protocol) return [];
  const facts: Array<{ label: string; value: string }> = [];
  const client = protocolLabels[protocol.downstreamProtocol];
  if (protocol.upstreamProtocol && protocol.upstreamTransport) {
    facts.push(
      { label: '客户端 → 上游', value: `${client} → ${protocolLabels[protocol.upstreamProtocol]}` },
      { label: '协议转换', value: protocol.converted ? '已转换' : '未转换' },
      { label: '传输方式', value: `${transportLabels[protocol.downstreamTransport]} → ${transportLabels[protocol.upstreamTransport]}` },
    );
    const counts = new Map<string, number>();
    for (const { endpoint } of protocol.dispatches) counts.set(endpoint, (counts.get(endpoint) ?? 0) + 1);
    facts.push({
      label: '上游端点',
      value: [...counts].map(([path, count]) => count > 1 ? `${path} × ${count}` : path).join(' / '),
    });
  } else {
    facts.push({ label: '客户端协议', value: client });
  }
  facts.push({ label: '发送次数', value: String(protocol.dispatchCount) });
  for (const [index, dispatch] of protocol.dispatches.entries()) {
    if (dispatch.requestBody) facts.push({
      label: protocol.dispatchCount === 1 ? '请求正文' : `第 ${index + 1} 次请求正文`,
      value: bodyLabels[dispatch.requestBody],
    });
  }
  if (protocol.retryReasons.length) {
    facts.push({ label: '重试原因', value: protocol.retryReasons.map((reason) => retryLabels[reason]).join('、') });
  }
  if (protocol.streamEndReason) facts.push({ label: '流结束原因', value: endLabels[protocol.streamEndReason] });
  return facts;
}
