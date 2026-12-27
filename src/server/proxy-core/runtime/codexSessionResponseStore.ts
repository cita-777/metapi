import assert from 'node:assert/strict';
import { extractResponsesTerminalResponseId } from '../../transformers/openai/responses/continuation.js';
import { config } from '../../config.js';

const MAX_CODEX_SESSION_RESPONSE_IDS = 10_000;
const MIN_CODEX_SESSION_RESPONSE_TTL_MS = 5 * 60 * 1000;

type SessionResponseEntry = {
  responseId: string;
  updatedAtMs: number;
};

const codexSessionResponseIds = new Map<string, SessionResponseEntry>();

const SCOPED_SESSION_SEGMENT_PREFIX = 'session:';
const SCOPED_STORE_KEY_SEGMENT_PATTERN = /^(site|account|channel):\d+$/;

function buildScopedSessionSegment(sessionId: string): string {
  return `${SCOPED_SESSION_SEGMENT_PREFIX}${encodeURIComponent(sessionId)}`;
}

function extractScopedSessionSegment(sessionId: string): string {
  const normalizedSessionId = normalizeSessionId(sessionId);
  if (!normalizedSessionId) return '';

  if (normalizedSessionId.startsWith(SCOPED_SESSION_SEGMENT_PREFIX)) {
    return normalizedSessionId;
  }

  const scopedSegments = normalizedSessionId
    .split('|')
    .map((segment) => segment.trim())
    .filter(Boolean);
  if (scopedSegments.length <= 1) return '';

  const sessionSegment = scopedSegments[scopedSegments.length - 1];
  if (!sessionSegment.startsWith(SCOPED_SESSION_SEGMENT_PREFIX)) {
    return '';
  }
  const scopeSegments = scopedSegments.slice(0, -1);
  if (!scopeSegments.every((segment) => SCOPED_STORE_KEY_SEGMENT_PATTERN.test(segment))) {
    return '';
  }
  return sessionSegment;
}

function getBareSessionStoreKey(sessionId: string): string {
  return extractScopedSessionSegment(sessionId);
}

function getFallbackSessionStoreKeys(sessionId: string): string[] {
  const normalizedSessionId = normalizeSessionId(sessionId);
  if (!normalizedSessionId) return [];

  const bareSessionKey = getBareSessionStoreKey(normalizedSessionId);
  if (!bareSessionKey) return [];
  if (normalizedSessionId === bareSessionKey) return [];
  return [bareSessionKey];
}

function getSessionStoreKeys(sessionId: string): string[] {
  const normalizedSessionId = normalizeSessionId(sessionId);
  if (!normalizedSessionId) return [];
  return [
    normalizedSessionId,
    ...getFallbackSessionStoreKeys(normalizedSessionId),
  ];
}

function reconcileScopedSessionFallback(bareSessionKey: string): void {
  if (!bareSessionKey) return;

  for (const key of codexSessionResponseIds.keys()) {
    if (key === bareSessionKey) continue;
    if (getBareSessionStoreKey(key) !== bareSessionKey) continue;
    codexSessionResponseIds.delete(key);
  }
}

function normalizeSessionId(sessionId: string): string {
  return sessionId.trim();
}

function getCodexSessionResponseTtlMs(): number {
  return Math.max(
    MIN_CODEX_SESSION_RESPONSE_TTL_MS,
    config.proxyStickySessionTtlMs,
  );
}

function isExpiredSessionResponseEntry(entry: SessionResponseEntry, nowMs = Date.now()): boolean {
  return (entry.updatedAtMs + getCodexSessionResponseTtlMs()) <= nowMs;
}

function sweepExpiredSessionResponseIds(nowMs = Date.now()): void {
  for (const [key, entry] of codexSessionResponseIds.entries()) {
    if (!isExpiredSessionResponseEntry(entry, nowMs)) continue;
    codexSessionResponseIds.delete(key);
  }
}

export function buildCodexSessionResponseStoreKey(input: {
  sessionId: string;
  siteId?: number | null;
  accountId?: number | null;
  channelId?: number | null;
}): string {
  const normalizedSessionId = normalizeSessionId(input.sessionId);
  if (!normalizedSessionId) return '';
  const parts = [
    input.siteId != null && Number.isFinite(input.siteId) && input.siteId > 0 ? `site:${Math.trunc(input.siteId)}` : '',
    input.accountId != null && Number.isFinite(input.accountId) && input.accountId > 0 ? `account:${Math.trunc(input.accountId)}` : '',
    input.channelId != null && Number.isFinite(input.channelId) && input.channelId > 0 ? `channel:${Math.trunc(input.channelId)}` : '',
    buildScopedSessionSegment(normalizedSessionId),
  ].filter(Boolean);
  return parts.join('|');
}

export function getCodexSessionResponseId(sessionId: string): string | null {
  const nowMs = Date.now();
  sweepExpiredSessionResponseIds(nowMs);
  const normalized = normalizeSessionId(sessionId);
  if (!normalized) return null;

  const direct = codexSessionResponseIds.get(normalized);
  if (direct) {
    direct.updatedAtMs = nowMs;
    for (const fallbackKey of getFallbackSessionStoreKeys(normalized)) {
      const fallback = codexSessionResponseIds.get(fallbackKey);
      if (fallback) fallback.updatedAtMs = nowMs;
    }
    return direct.responseId;
  }

  for (const fallbackKey of getFallbackSessionStoreKeys(normalized)) {
    const fallback = codexSessionResponseIds.get(fallbackKey);
    if (fallback) {
      reconcileScopedSessionFallback(fallbackKey);
      fallback.updatedAtMs = nowMs;
      return fallback.responseId;
    }
  }

  return null;
}

export function setCodexSessionResponseId(sessionId: string, responseId: string): void {
  const nowMs = Date.now();
  sweepExpiredSessionResponseIds(nowMs);
  const normalizedSessionId = normalizeSessionId(sessionId);
  const normalizedResponseId = responseId.trim();
  if (!normalizedSessionId || !normalizedResponseId) return;

  for (const key of getSessionStoreKeys(normalizedSessionId)) {
    codexSessionResponseIds.delete(key);
    codexSessionResponseIds.set(key, {
      responseId: normalizedResponseId,
      updatedAtMs: nowMs,
    });
  }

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
      if (entry && codexSessionResponseIds.get(key) === entry) clearCodexSessionResponseId(key, entry.responseId);
    }
  };
}

export function resetCodexSessionResponseStore(): void {
  codexSessionResponseIds.clear();
}

export function rememberCodexSessionResponseId(sessionId: string, payload: unknown): void {
  const responseId = extractResponsesTerminalResponseId(payload);
  if (!responseId) return;
  setCodexSessionResponseId(sessionId, responseId);
}
