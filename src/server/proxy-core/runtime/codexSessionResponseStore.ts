import assert from 'node:assert/strict';
import { extractResponsesTerminalResponseId } from '../../transformers/openai/responses/continuation.js';
import { config } from '../../config.js';

const MAX_CODEX_SESSION_RESPONSE_IDS = 10_000;
const MIN_CODEX_SESSION_RESPONSE_TTL_MS = 5 * 60 * 1000;

type SessionResponseEntry = {
  responseId: string;
  updatedAtMs: number;
  fallbackKey?: string;
};

const codexSessionResponseIds = new Map<string, SessionResponseEntry>();
// 读取会续期，但不改变按写入顺序淘汰的队列。只记更新时间的下界，续期和删除只会让下次扫描提前。
let earliestUpdateMs = Infinity;

const SCOPED_SESSION_SEGMENT_PREFIX = 'session:';
const SCOPED_STORE_KEY_SEGMENT_PATTERN = /^(site|account|channel):\d+$/;

function buildScopedSessionSegment(sessionId: string, downstreamKeyId?: number | null): string {
  // 换通道时会退到最后一段。把密钥 ID 放在这段内，客户端传入的冒号会编码，无法与分隔符混淆。
  const owner = downstreamKeyId == null ? '' : `${downstreamKeyId}:`;
  return `${SCOPED_SESSION_SEGMENT_PREFIX}${owner}${encodeURIComponent(sessionId)}`;
}

function getFallbackSessionKey(key: string): string | undefined {
  if (key.startsWith(SCOPED_SESSION_SEGMENT_PREFIX) || !key.includes('|')) return;
  const parts = key.split('|').map((part) => part.trim()).filter(Boolean);
  const session = parts.pop();
  if (session?.startsWith(SCOPED_SESSION_SEGMENT_PREFIX) && parts.length > 0
    && parts.every((part) => SCOPED_STORE_KEY_SEGMENT_PATTERN.test(part))) {
    return session;
  }
}

function getSessionStoreKeys(sessionId: string): string[] {
  const key = sessionId.trim();
  if (!key) return [];
  const fallbackKey = getFallbackSessionKey(key);
  return fallbackKey ? [key, fallbackKey] : [key];
}

function writeSessionEntry(key: string, responseId: string, updatedAtMs: number, fallbackKey?: string): void {
  // 替换也算一次新写入，移动到淘汰队列的末尾。
  codexSessionResponseIds.delete(key);
  codexSessionResponseIds.set(key, { responseId, updatedAtMs, fallbackKey });
}

function getCodexSessionResponseTtlMs(): number {
  return Math.max(
    MIN_CODEX_SESSION_RESPONSE_TTL_MS,
    config.proxyStickySessionTtlMs,
  );
}

function sweepExpiredSessionResponseIds(nowMs: number): void {
  const ttlMs = getCodexSessionResponseTtlMs();
  // 本次读写可能在系统时钟回拨后续期或写入。
  earliestUpdateMs = Math.min(earliestUpdateMs, nowMs);
  if (earliestUpdateMs + ttlMs > nowMs) return;

  earliestUpdateMs = nowMs;
  for (const [key, entry] of codexSessionResponseIds) {
    if (entry.updatedAtMs + ttlMs <= nowMs) {
      codexSessionResponseIds.delete(key);
    } else {
      earliestUpdateMs = Math.min(earliestUpdateMs, entry.updatedAtMs);
    }
  }
}

export function buildCodexSessionResponseStoreKey(input: {
  sessionId: string;
  downstreamKeyId?: number | null;
  siteId?: number | null;
  accountId?: number | null;
  channelId?: number | null;
}): string {
  const normalizedSessionId = input.sessionId.trim();
  if (!normalizedSessionId) return '';
  const parts = [
    input.siteId != null && Number.isFinite(input.siteId) && input.siteId > 0 ? `site:${Math.trunc(input.siteId)}` : '',
    input.accountId != null && Number.isFinite(input.accountId) && input.accountId > 0 ? `account:${Math.trunc(input.accountId)}` : '',
    input.channelId != null && Number.isFinite(input.channelId) && input.channelId > 0 ? `channel:${Math.trunc(input.channelId)}` : '',
    buildScopedSessionSegment(normalizedSessionId, input.downstreamKeyId),
  ].filter(Boolean);
  return parts.join('|');
}

export function getCodexSessionResponseId(sessionId: string): string | null {
  const nowMs = Date.now();
  sweepExpiredSessionResponseIds(nowMs);
  const normalized = sessionId.trim();
  if (!normalized) return null;

  const direct = codexSessionResponseIds.get(normalized);
  if (direct) {
    direct.updatedAtMs = nowMs;
    const fallback = direct.fallbackKey && codexSessionResponseIds.get(direct.fallbackKey);
    if (fallback) fallback.updatedAtMs = nowMs;
    return direct.responseId;
  }

  const fallbackKey = getFallbackSessionKey(normalized);
  if (!fallbackKey) return null;
  const fallback = codexSessionResponseIds.get(fallbackKey);
  if (!fallback) return null;

  // 通道切换后不能再取旧范围的 ID。复用写入时已解析的裸会话键。
  for (const [key, entry] of codexSessionResponseIds) {
    if (entry.fallbackKey === fallbackKey) codexSessionResponseIds.delete(key);
  }
  fallback.updatedAtMs = nowMs;
  return fallback.responseId;
}

export function setCodexSessionResponseId(sessionId: string, responseId: string): void {
  const nowMs = Date.now();
  sweepExpiredSessionResponseIds(nowMs);
  const [key, fallbackKey] = getSessionStoreKeys(sessionId);
  const normalizedResponseId = responseId.trim();
  if (!key || !normalizedResponseId) return;

  writeSessionEntry(key, normalizedResponseId, nowMs, fallbackKey);
  if (fallbackKey) writeSessionEntry(fallbackKey, normalizedResponseId, nowMs);

  while (codexSessionResponseIds.size > MAX_CODEX_SESSION_RESPONSE_IDS) {
    const oldestKey = codexSessionResponseIds.keys().next().value;
    assert(oldestKey !== undefined);
    codexSessionResponseIds.delete(oldestKey);
  }
}

export function clearCodexSessionResponseId(sessionId: string, rejectedId?: string): void {
  // 等待上游期间，其他请求可能已分别更新了范围键和裸会话键。
  for (const key of getSessionStoreKeys(sessionId)) {
    if (rejectedId !== undefined && codexSessionResponseIds.get(key)?.responseId !== rejectedId) continue;
    codexSessionResponseIds.delete(key);
  }
}

// 只清理派发前的缓存。范围键和裸会话键可能不同，本轮或并发请求写回的条目都要保留。
export function prepareCodexSessionResponseCleanup(sessionId: string) {
  const previous = getSessionStoreKeys(sessionId).map(key => [key, codexSessionResponseIds.get(key)] as const);
  return () => {
    for (const [key, entry] of previous) {
      if (entry && codexSessionResponseIds.get(key) === entry) codexSessionResponseIds.delete(key);
    }
  };
}

export function resetCodexSessionResponseStore(): void {
  codexSessionResponseIds.clear();
  earliestUpdateMs = Infinity;
}

export function rememberCodexSessionResponseId(sessionId: string, payload: unknown): void {
  const responseId = extractResponsesTerminalResponseId(payload);
  if (!responseId) return;
  setCodexSessionResponseId(sessionId, responseId);
}
