import { getHeaderValue } from '../../shared/headers.js';
import { isRecord } from '../../shared/values.js';
import type { CliProfileDefinition } from './types.js';

const claudeCodeUserIdPattern = /^user_[0-9a-f]{64}_account__session_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const claudeCodeUserAgentPattern = /^claude-cli\/\d+\.\d+\.\d+/i;

function isClaudeSurface(path: string): boolean {
  const normalizedPath = path.trim().toLowerCase();
  return normalizedPath === '/v1/messages'
    || normalizedPath === '/anthropic/v1/messages'
    || normalizedPath === '/v1/messages/count_tokens';
}

function hasClaudeCodeHeaderFingerprint(headers: Record<string, unknown> | undefined): boolean {
  const userAgent = getHeaderValue(headers, 'user-agent', { stopAtEmptyString: true }) || '';
  if (!claudeCodeUserAgentPattern.test(userAgent)) return false;
  if (!getHeaderValue(headers, 'anthropic-beta', { stopAtEmptyString: true })) return false;
  if (!getHeaderValue(headers, 'anthropic-version', { stopAtEmptyString: true })) return false;
  return (getHeaderValue(headers, 'x-app', { stopAtEmptyString: true }) || '').trim().toLowerCase() === 'cli';
}

export function extractClaudeCodeSessionId(userId: string): string | null {
  const trimmed = userId.trim();
  if (!claudeCodeUserIdPattern.test(trimmed)) return null;

  const sessionPrefix = '__session_';
  const sessionIndex = trimmed.lastIndexOf(sessionPrefix);
  if (sessionIndex === -1) return null;

  const sessionId = trimmed.slice(sessionIndex + sessionPrefix.length).trim();
  return sessionId || null;
}

export const claudeCodeCliProfile: CliProfileDefinition = {
  id: 'claude_code',
  capabilities: {
    supportsResponsesCompact: false,
    supportsResponsesWebsocketIncremental: false,
    preservesContinuation: true,
    supportsCountTokens: true,
    echoesTurnState: false,
  },
  detect(input) {
    if (!isClaudeSurface(input.downstreamPath)) return null;
    const userId = isRecord(input.body) && isRecord(input.body.metadata) && typeof input.body.metadata.user_id === 'string'
      ? input.body.metadata.user_id.trim()
      : '';
    const sessionId = userId ? extractClaudeCodeSessionId(userId) : null;
    if (!sessionId && !hasClaudeCodeHeaderFingerprint(input.headers)) return null;

    return {
      id: 'claude_code',
      ...(sessionId ? { sessionId, traceHint: sessionId } : {}),
      clientAppId: 'claude_code',
      clientAppName: 'Claude Code',
      clientConfidence: 'exact',
    };
  },
};
