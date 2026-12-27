import {
  parseProxyLogFields,
  parseProxyLogMetadata,
  serializeProxyProtocol,
  type ProxyProtocolObservation,
  type ParsedProxyLogMetadata,
  type ProxyLogUsageSource,
} from '../../shared/proxyLogMeta.js';

// 备份可跨数据库恢复，协议前缀不能让原本可写的日志超过 MySQL TEXT 的字节上限。
const MYSQL_TEXT_MAX_BYTES = 65_535;

type ComposeProxyLogMessageArgs = {
  protocol?: ProxyProtocolObservation | null;
  clientKind?: string | null;
  sessionId?: string | null;
  traceHint?: string | null;
  downstreamPath?: string | null;
  upstreamPath?: string | null;
  usageSource?: ProxyLogUsageSource;
  errorMessage?: string | null;
};

export type ParsedProxyLogMessageMeta = ParsedProxyLogMetadata;

export function parseProxyLogMessageMeta(rawMessage: string): ParsedProxyLogMessageMeta {
  return parseProxyLogMetadata(rawMessage);
}

/** 两代日志接口保留原来的消息格式，单独返回已校验的协议元信息。 */
export function projectProxyLogMessage(rawMessage: string | null) {
  const metadata = parseProxyLogMessageMeta(rawMessage ?? '');
  const errorMessage = metadata.protocol && rawMessage
    ? rawMessage.slice(rawMessage.indexOf(']') + 1).trimStart() || null
    : rawMessage;
  return { ...metadata, errorMessage };
}

export function composeProxyLogMessage({
  protocol,
  clientKind,
  sessionId,
  traceHint,
  downstreamPath,
  upstreamPath,
  usageSource,
  errorMessage,
}: ComposeProxyLogMessageArgs): string | null {
  const rawMessage = typeof errorMessage === 'string' ? errorMessage.trim() : '';
  const parsed = parseProxyLogFields(rawMessage);
  const finalClientKind = (clientKind || parsed.clientKind || '').trim();
  const finalSessionId = (sessionId || traceHint || parsed.sessionId || '').trim();
  const finalDownstreamPath = (downstreamPath || parsed.downstreamPath || '').trim();
  const finalUpstreamPath = (upstreamPath || parsed.upstreamPath || '').split('?', 1)[0].trim();
  const finalUsageSource = (usageSource || parsed.usageSource || '').trim();
  const finalMessageText = parsed.messageText.trim();

  const prefixParts: string[] = [];
  if (finalClientKind) prefixParts.push(`[client:${finalClientKind}]`);
  if (finalSessionId) prefixParts.push(`[session:${finalSessionId}]`);
  if (finalDownstreamPath) prefixParts.push(`[downstream:${finalDownstreamPath}]`);
  if (finalUpstreamPath) prefixParts.push(`[upstream:${finalUpstreamPath}]`);
  if (finalUsageSource) prefixParts.push(`[usage:${finalUsageSource}]`);

  if (finalMessageText) prefixParts.push(finalMessageText);
  const message = prefixParts.join(' ') || null;
  const prefix = protocol && serializeProxyProtocol(protocol);
  if (!prefix) return message;
  const observed = message ? `${prefix} ${message}` : prefix;
  return Buffer.byteLength(observed, 'utf8') <= MYSQL_TEXT_MAX_BYTES ? observed : message;
}
