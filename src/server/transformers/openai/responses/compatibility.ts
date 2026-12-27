import { asTrimmedString, cloneJsonValue, isRecord } from '../../../shared/values.js';
import { asFiniteNumber } from '../../../shared/numbers.js';
import {
  normalizeResponsesInputForCompatibility,
  normalizeResponsesMessageContent,
  normalizeResponsesMessageItem,
} from './normalization.js';
import {
  convertOpenAiBodyToResponsesBody,
  sanitizeResponsesBodyForProxy,
} from './conversion.js';
import {
  hasEndpointMismatchHint,
  inferRequiredEndpointFromProtocolError,
} from '../../shared/endpointCompatibility.js';

export function buildResponsesCompatibilityBodies(
  body: Record<string, unknown>,
  options?: {
    sitePlatform?: string;
  },
): Record<string, unknown>[] {
  const candidates: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  const useSemanticDedupe = asTrimmedString(options?.sitePlatform).toLowerCase() === 'sub2api';
  const getKey = (candidate: Record<string, unknown>): string | null => {
    if (!useSemanticDedupe) return JSON.stringify(candidate);
    try {
      return fingerprintCompatibilityValue(candidate);
    } catch (error) {
      // 深层 JSON 可能超出递归指纹的栈深度，其他兼容请求仍可重试。
      console.warn('[responses] 无法计算兼容请求的语义指纹', error);
      return null;
    }
  };

  const originalKey = getKey(body);
  if (originalKey !== null) seen.add(originalKey);

  const push = (next: Record<string, unknown> | null) => {
    if (!next) return;
    const key = getKey(next);
    if (key === null || seen.has(key)) return;
    seen.add(key);
    candidates.push(next);
  };

  push(stripResponsesMetadata(body));
  const coreModel = typeof body.model === 'string' ? body.model.trim() : '';
  if (coreModel && body.input !== undefined) {
    const richCandidate: Record<string, unknown> = {
      model: coreModel,
      input: body.input,
      stream: body.stream === true,
    };
    const maxOutputTokens = asFiniteNumber(body.max_output_tokens, null);
    if (maxOutputTokens !== null && maxOutputTokens > 0) {
      richCandidate.max_output_tokens = Math.trunc(maxOutputTokens);
    }
    const temperature = asFiniteNumber(body.temperature, null);
    if (temperature !== null) richCandidate.temperature = temperature;
    const topP = asFiniteNumber(body.top_p, null);
    if (topP !== null) richCandidate.top_p = topP;
    const instructions = getExplicitResponsesInstructions(body);
    if (instructions !== null) richCandidate.instructions = instructions;

    const passthroughFields = [
      'tools',
      'tool_choice',
      'parallel_tool_calls',
      'include',
      'reasoning',
      'previous_response_id',
      'truncation',
      'text',
      'service_tier',
      'safety_identifier',
      'max_tool_calls',
      'prompt_cache_key',
      'prompt_cache_retention',
      'background',
      'top_logprobs',
    ] as const;
    if (useSemanticDedupe && body.store !== undefined) {
      richCandidate.store = cloneJsonValue(body.store);
    }
    for (const key of passthroughFields) {
      if (body[key] === undefined) continue;
      richCandidate[key] = cloneJsonValue(body[key]);
    }
    push(richCandidate);
  }
  if (!shouldPreserveResponsesCompatibilitySemantics(options?.sitePlatform, body)) {
    push(buildStrictResponsesBody(body));
  }
  return candidates;
}

export function buildResponsesCompatibilityHeaderCandidates(
  headers: Record<string, string>,
  stream: boolean,
  options?: {
    sitePlatform?: string;
  },
): Record<string, string>[] {
  const candidates: Record<string, string>[] = [];
  const seen = new Set<string>();
  const push = (next: Record<string, string>) => {
    const normalizedEntries = Object.entries(next)
      .filter(([, value]) => value.trim().length > 0)
      .map(([key, value]) => [key.toLowerCase(), value] as const)
      .sort(([a], [b]) => a.localeCompare(b));
    const key = JSON.stringify(normalizedEntries);
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push(Object.fromEntries(normalizedEntries));
  };

  push(headers);

  const normalizedSitePlatform = asTrimmedString(options?.sitePlatform).toLowerCase();
  if (normalizedSitePlatform === 'sub2api') {
    push(buildSub2ApiResponsesCompatibilityHeaders(headers, stream));
    return candidates;
  }

  const minimal: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (
      key === 'authorization'
      || key === 'x-api-key'
      || key === 'content-type'
      || key === 'accept'
    ) {
      minimal[key] = rawValue;
    }
  }
  if (!minimal['content-type']) minimal['content-type'] = 'application/json';
  if (stream && !minimal.accept) minimal.accept = 'text/event-stream';
  push(minimal);

  return candidates;
}

export function shouldRetryResponsesCompatibility(input: {
  endpoint: string;
  status: number;
  rawErrText: string;
  body: Record<string, unknown>;
}): boolean {
  if (input.endpoint !== 'responses') return false;
  if (input.status !== 400) return false;
  const parsedError = parseUpstreamErrorShape(input.rawErrText);
  const type = parsedError.type.trim().toLowerCase();
  const code = parsedError.code.trim().toLowerCase();
  const message = parsedError.message.trim().toLowerCase();
  const compact = `${type} ${code} ${message}`.trim();
  const rawCompact = input.rawErrText.toLowerCase();
  const requiredEndpoint = inferRequiredEndpointFromProtocolError(input.rawErrText);

  if (
    compact.includes('invalid_api_key')
    || compact.includes('authentication')
    || compact.includes('unauthorized')
    || compact.includes('forbidden')
    || compact.includes('insufficient_quota')
    || compact.includes('rate_limit')
  ) {
    return false;
  }

  const hasCompatibilityHint = (
    compact.includes('unsupported')
    || compact.includes('not supported')
    || compact.includes('application/json')
    || compact.includes('content-type')
    || compact.includes('request validation failed')
    || requiredEndpoint !== null
    || hasEndpointMismatchHint(input.rawErrText)
    || compact.includes('invalid_request_error')
    || compact.includes('bad_response_status_code')
    || compact.includes('openai_error')
    || compact.includes('unsupported legacy protocol')
  );
  if (hasCompatibilityHint) return true;

  const compatibilityCandidates = buildResponsesCompatibilityBodies(input.body);
  if (compatibilityCandidates.length > 0) {
    if (type === 'upstream_error' || code === 'upstream_error') return true;
    if (message === 'upstream_error' || message === 'upstream request failed') return true;
    if (rawCompact.includes('upstream_error')) return true;
    if (compact.length > 0) return true;
  }

  return false;
}

export function shouldDowngradeResponsesChatToMessages(
  endpointPath: string,
  status: number,
  upstreamErrorText: string,
): boolean {
  if (!endpointPath.includes('/chat/completions')) return false;
  if (status < 400 || status >= 500) return false;
  return inferRequiredEndpointFromProtocolError(upstreamErrorText) === 'messages';
}

function fingerprintCompatibilityValue(value: unknown): string {
  if (value === undefined) return '__undefined__';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => fingerprintCompatibilityValue(item)).join(',')}]`;
  }
  const entries = Object.entries(value)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, item]) => `${JSON.stringify(key)}:${fingerprintCompatibilityValue(item)}`);
  return `{${entries.join(',')}}`;
}

function parseUpstreamErrorShape(rawText: string): {
  type: string;
  code: string;
  message: string;
} {
  try {
    const parsed = JSON.parse(rawText) as Record<string, unknown>;
    const error = (parsed.error && typeof parsed.error === 'object')
      ? parsed.error as Record<string, unknown>
      : parsed;
    return {
      type: typeof error.type === 'string' ? error.type.trim().toLowerCase() : '',
      code: typeof error.code === 'string' ? error.code.trim().toLowerCase() : '',
      message: typeof error.message === 'string' ? error.message.trim() : '',
    };
  } catch {
    return { type: '', code: '', message: '' };
  }
}

function getExplicitResponsesInstructions(body: Record<string, unknown>): string | null {
  if (!Object.prototype.hasOwnProperty.call(body, 'instructions')) return null;
  return typeof body.instructions === 'string' ? body.instructions : '';
}

function shouldPreserveResponsesCompatibilitySemantics(
  sitePlatform: string | undefined,
  body: Record<string, unknown>,
): boolean {
  if (asTrimmedString(sitePlatform).toLowerCase() !== 'sub2api') return false;
  return [
    'store',
    'include',
    'reasoning',
    'previous_response_id',
    'truncation',
    'text',
    'service_tier',
    'safety_identifier',
    'max_tool_calls',
    'prompt_cache_key',
    'prompt_cache_retention',
    'background',
    'top_logprobs',
  ].some((key) => body[key] !== undefined);
}

const SUB2API_RESPONSES_COMPATIBILITY_HEADER_ALLOWLIST = new Set([
  'accept',
  'accept-language',
  'authorization',
  'content-type',
  'conversation-id',
  'conversation_id',
  'openai-beta',
  'originator',
  'session-id',
  'session_id',
  'user-agent',
  'x-api-key',
  'x-codex-turn-metadata',
  'x-codex-turn-state',
]);

function buildSub2ApiResponsesCompatibilityHeaders(
  headers: Record<string, string>,
  stream: boolean,
): Record<string, string> {
  const next: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (!SUB2API_RESPONSES_COMPATIBILITY_HEADER_ALLOWLIST.has(key)) continue;
    next[key] = rawValue;
  }
  if (!next['content-type']) next['content-type'] = 'application/json';
  if (stream && !next.accept) next.accept = 'text/event-stream';
  return next;
}

function stripResponsesMetadata(
  body: Record<string, unknown>,
): Record<string, unknown> | null {
  if (!Object.prototype.hasOwnProperty.call(body, 'metadata')) return null;
  const next = { ...body };
  delete next.metadata;
  return next;
}

function buildStrictResponsesBody(
  body: Record<string, unknown>,
): Record<string, unknown> | null {
  const model = typeof body.model === 'string' ? body.model.trim() : '';
  if (!model) return null;
  if (body.input === undefined) return null;

  const explicitInstructions = getExplicitResponsesInstructions(body);

  return {
    model,
    input: body.input,
    stream: body.stream === true,
    ...(isRecord(body.text) && body.text.format !== undefined ? { text: { format: body.text.format } } : {}),
    ...(body.tools !== undefined ? { tools: cloneJsonValue(body.tools) } : {}),
    ...(body.tool_choice !== undefined ? { tool_choice: cloneJsonValue(body.tool_choice) } : {}),
    ...(explicitInstructions !== null
      ? { instructions: explicitInstructions }
      : {}),
  };
}

export {
  convertOpenAiBodyToResponsesBody,
  normalizeResponsesInputForCompatibility,
  normalizeResponsesMessageContent,
  normalizeResponsesMessageItem,
  sanitizeResponsesBodyForProxy,
};
