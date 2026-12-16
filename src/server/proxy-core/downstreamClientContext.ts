import { detectCliProfile } from './cliProfiles/registry.js';
import type {
  CliProfileClientConfidence,
  CliProfileId,
} from './cliProfiles/types.js';

export type DownstreamClientKind = CliProfileId;
export type DownstreamClientConfidence = CliProfileClientConfidence | 'user_agent';

export type DownstreamClientContext = {
  clientKind: DownstreamClientKind;
  sessionId?: string;
  traceHint?: string;
  clientAppId?: string;
  clientAppName?: string;
  clientConfidence?: DownstreamClientConfidence;
};

type NormalizedClientHeaders = Record<string, string[]>;

type DownstreamClientBodySummary = {
  topLevelKeys: string[];
  metadataUserId: string | null;
  hasOpenCodeSystemPrompt: boolean;
};

type DownstreamClientFingerprintInput = {
  downstreamPath: string;
  headers: NormalizedClientHeaders;
  bodySummary: DownstreamClientBodySummary;
};

type DownstreamClientFingerprintRule = {
  id: string;
  name: string;
  priority: number;
  match(input: DownstreamClientFingerprintInput): DownstreamClientConfidence | null;
};

type DownstreamResolvedClientApp = {
  clientAppId: string;
  clientAppName: string;
  clientConfidence: DownstreamClientConfidence;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function normalizeHeaderValues(value: unknown): string[] {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed ? [trimmed] : [];
  }

  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function normalizeHeaders(headers?: Record<string, unknown>): NormalizedClientHeaders {
  if (!headers) return {};

  const normalized: NormalizedClientHeaders = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.trim().toLowerCase();
    if (!key) continue;
    const values = normalizeHeaderValues(rawValue);
    if (values.length === 0) continue;
    normalized[key] = normalized[key]
      ? [...normalized[key], ...values]
      : values;
  }
  return normalized;
}

/**
 * Session identity for clients without a dedicated CLI profile (Pi, omp and
 * other OpenAI/Anthropic SDK users). These headers name the conversation, not
 * one request: `x-session-affinity` is what magpie's Pi/omp wiring sends,
 * `session_id` is what Codex sends, and the conversation ids cover gateways
 * that forward their own. Never use per-request ids such as `x-request-id`:
 * a new key every turn is worse than no key at all.
 */
const GENERIC_SESSION_HEADERS = [
  'x-session-affinity',
  'session_id',
  'x-session-id',
  'conversation_id',
  'conversation-id',
  'x-conversation-id',
] as const;

function detectGenericSessionId(headers: NormalizedClientHeaders): string | null {
  for (const key of GENERIC_SESSION_HEADERS) {
    const value = (headers[key] || [])[0]?.trim();
    // `|` separates the sticky-affinity key parts; a session id containing it
    // would make different conversations collide.
    if (value && value.length <= 200 && !value.includes('|')) return value;
  }
  return null;
}

function headerEquals(headers: NormalizedClientHeaders, key: string, expected: string): boolean {
  const normalizedExpected = expected.trim().toLowerCase();
  return (headers[key.trim().toLowerCase()] || []).some((value) => value.trim().toLowerCase() === normalizedExpected);
}

function headerIncludes(headers: NormalizedClientHeaders, key: string, expectedFragment: string): boolean {
  const normalizedExpected = expectedFragment.trim().toLowerCase();
  return (headers[key.trim().toLowerCase()] || []).some((value) => value.trim().toLowerCase().includes(normalizedExpected));
}

function normalizeClientDisplayName(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length <= 120 ? trimmed : trimmed.slice(0, 120).trim() || null;
}

function normalizeClientAppId(value: string): string | null {
  const normalized = value.trim().toLowerCase();
  return normalized || null;
}

function parseExplicitClientSelfReportValue(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;

  try {
    const parsed = JSON.parse(trimmed);
    if (isRecord(parsed)) {
      for (const key of ['client', 'name', 'app']) {
        const raw = parsed[key];
        if (typeof raw !== 'string') continue;
        const normalized = normalizeClientDisplayName(raw);
        if (normalized) return normalized;
      }
    }
  } catch {
    return normalizeClientDisplayName(trimmed);
  }

  return null;
}

function buildBodySummary(body: unknown): DownstreamClientBodySummary {
  if (!isRecord(body)) {
    return {
      topLevelKeys: [],
      metadataUserId: null,
      hasOpenCodeSystemPrompt: false,
    };
  }

  const metadataUserId = isRecord(body.metadata) && typeof body.metadata.user_id === 'string'
    ? body.metadata.user_id.trim() || null
    : null;
  const systemPromptTexts = (
    typeof body.system === 'string'
      ? [body.system]
      : Array.isArray(body.system)
        ? body.system.map((entry) => {
          if (typeof entry === 'string') return entry;
          if (!isRecord(entry)) return '';
          return typeof entry.text === 'string' ? entry.text : '';
        })
        : []
  ).filter((entry) => entry.trim().length > 0);
  const normalizedSystemPrompt = systemPromptTexts
    .join('\n')
    .trim()
    .toLowerCase();
  const hasOpenCodeSystemPrompt = normalizedSystemPrompt.includes('you are opencode, an interactive cli tool')
    || normalizedSystemPrompt.includes('file called opencode.md');

  return {
    topLevelKeys: Object.keys(body).sort((left, right) => left.localeCompare(right)),
    metadataUserId,
    hasOpenCodeSystemPrompt,
  };
}

const appFingerprintRegistry: DownstreamClientFingerprintRule[] = [
  {
    id: 'opencode',
    name: 'OpenCode',
    priority: 110,
    match(input) {
      const hasTitle = headerIncludes(input.headers, 'x-title', 'opencode');
      const hasReferer = headerIncludes(input.headers, 'http-referer', 'opencode.ai')
        || headerIncludes(input.headers, 'referer', 'opencode.ai')
        || headerIncludes(input.headers, 'origin', 'opencode.ai');
      const hasUserAgent = headerIncludes(input.headers, 'user-agent', 'opencode/');

      if (hasTitle || hasReferer || hasUserAgent) {
        return 'exact';
      }

      return input.bodySummary.hasOpenCodeSystemPrompt ? 'heuristic' : null;
    },
  },
  {
    id: 'cherry_studio',
    name: 'Cherry Studio',
    priority: 100,
    match(input) {
      const hasTitle = headerEquals(input.headers, 'x-title', 'Cherry Studio');
      const hasReferer = headerEquals(input.headers, 'http-referer', 'https://cherry-ai.com')
        || headerEquals(input.headers, 'referer', 'https://cherry-ai.com');

      if (hasTitle && hasReferer) {
        return 'exact';
      }

      const weakSignals = [
        headerIncludes(input.headers, 'user-agent', 'cherrystudio'),
        headerIncludes(input.headers, 'x-title', 'cherry studio'),
        headerIncludes(input.headers, 'http-referer', 'cherry-ai.com'),
        headerIncludes(input.headers, 'referer', 'cherry-ai.com'),
      ];

      return weakSignals.some(Boolean) ? 'heuristic' : null;
    },
  },
];

function detectDownstreamClientFingerprint(input: {
  downstreamPath: string;
  headers?: Record<string, unknown>;
  body?: unknown;
}) {
  const fingerprintInput: DownstreamClientFingerprintInput = {
    downstreamPath: input.downstreamPath,
    headers: normalizeHeaders(input.headers),
    bodySummary: buildBodySummary(input.body),
  };

  let matchedRule: DownstreamClientFingerprintRule | null = null;
  let matchedConfidence: DownstreamClientConfidence | null = null;

  for (const rule of appFingerprintRegistry) {
    const confidence = rule.match(fingerprintInput);
    if (!confidence) continue;
    if (!matchedRule || rule.priority > matchedRule.priority) {
      matchedRule = rule;
      matchedConfidence = confidence;
    }
  }

  if (!matchedRule || !matchedConfidence) {
    return null;
  }

  return {
    clientAppId: matchedRule.id,
    clientAppName: matchedRule.name,
    clientConfidence: matchedConfidence,
  };
}

/**
 * Last-resort client detection: when no explicit signal matches (x-title,
 * referer, originator, x-openai-client-user-agent or a CLI profile), fall back
 * to the downstream User-Agent as sent. The UI trims it for display, so nothing
 * is lost here.
 */
function detectUserAgentClient(headers: NormalizedClientHeaders): DownstreamResolvedClientApp | null {
  for (const value of headers['user-agent'] || []) {
    const clientAppName = normalizeClientDisplayName(value);
    if (!clientAppName) continue;
    const productToken = value.split('/')[0]?.trim().split(/\s+/)[0]?.toLowerCase() || '';
    return {
      clientAppId: normalizeClientAppId(productToken) || 'user_agent',
      clientAppName,
      // Not a guess: this is the User-Agent the client actually sent, so it must
      // not carry the "heuristic" badge the UI shows for inferred identities.
      clientConfidence: 'user_agent',
    };
  }

  return null;
}

function detectExplicitClientSelfReport(headers: NormalizedClientHeaders): DownstreamResolvedClientApp | null {
  for (const value of headers['x-openai-client-user-agent'] || []) {
    const clientAppName = parseExplicitClientSelfReportValue(value);
    if (!clientAppName) continue;
    return {
      clientAppId: normalizeClientAppId(clientAppName) || 'self_reported_client',
      clientAppName,
      clientConfidence: 'exact',
    };
  }

  for (const value of headers['user-agent'] || []) {
    const normalized = value.trim().toLowerCase();
    if (!normalized.startsWith('openclaw/')) continue;
    return {
      clientAppId: 'openclaw',
      clientAppName: 'OpenClaw',
      clientConfidence: 'exact',
    };
  }

  return null;
}

export function detectDownstreamClientContext(input: {
  downstreamPath: string;
  headers?: Record<string, unknown>;
  body?: unknown;
}): DownstreamClientContext {
  const detected = detectCliProfile(input);
  const normalizedHeaders = normalizeHeaders(input.headers);
  const genericSessionId = detected.sessionId ? null : detectGenericSessionId(normalizedHeaders);
  const sessionId = detected.sessionId || genericSessionId || undefined;
  const traceHint = detected.traceHint || genericSessionId || undefined;
  const explicitSelfReport = detectExplicitClientSelfReport(normalizedHeaders);
  const fingerprint = detectDownstreamClientFingerprint(input);
  const profileClientApp = fingerprint || explicitSelfReport
    ? null
    : (
      detected.clientAppId && detected.clientAppName
        ? {
          clientAppId: detected.clientAppId,
          clientAppName: detected.clientAppName,
          ...(detected.clientConfidence ? { clientConfidence: detected.clientConfidence } : {}),
        }
        : null
    );
  const userAgentClient = fingerprint || explicitSelfReport || profileClientApp
    ? null
    : detectUserAgentClient(normalizedHeaders);
  return {
    clientKind: detected.id,
    ...(sessionId ? { sessionId } : {}),
    ...(traceHint ? { traceHint } : {}),
    ...(explicitSelfReport || fingerprint || profileClientApp || userAgentClient || {}),
  };
}
