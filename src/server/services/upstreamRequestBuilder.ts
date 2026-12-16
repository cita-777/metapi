import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { resolveProviderProfile } from '../proxy-core/providers/registry.js';
import { config } from '../config.js';
import { applyPayloadRules } from './payloadRules.js';
import type { DownstreamFormat } from '../transformers/shared/normalized.js';
import {
  convertOpenAiBodyToResponsesBody as convertOpenAiBodyToResponsesBodyViaTransformer,
  sanitizeResponsesBodyForProxy as sanitizeResponsesBodyForProxyViaTransformer,
} from '../transformers/openai/responses/conversion.js';
import { normalizeCodexResponsesBodyForProxy } from '../transformers/openai/responses/codexCompatibility.js';
import { asTrimmedString } from '../shared/trimString.js';
import { CODEX_CLI_USER_AGENT } from '../shared/codexClientFamily.js';
import { isCodexGatedPlatform, isCodexGroupGatedPlatform } from '../shared/codexGatedPlatforms.js';
import {
  convertOpenAiBodyToAnthropicMessagesBody,
  sanitizeAnthropicMessagesBody,
  stripClaudeBillingHeaderLine,
} from '../transformers/anthropic/messages/conversion.js';
import {
  buildGeminiGenerateContentRequestFromOpenAi,
} from '../transformers/gemini/generate-content/requestBridge.js';
import {

  buildClaudeRuntimeHeaders,
  buildCodexRuntimeHeaders,
  getInputHeader,
  headerValueToString,
} from '../proxy-core/providers/headerUtils.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object';
}

function resolveRequestedModelForPayloadRules(input: {
  modelName: string;
  openaiBody: Record<string, unknown>;
  claudeOriginalBody?: Record<string, unknown>;
  responsesOriginalBody?: Record<string, unknown>;
}): string {
  return (
    asTrimmedString(input.responsesOriginalBody?.model)
    || asTrimmedString(input.claudeOriginalBody?.model)
    || asTrimmedString(input.openaiBody.model)
    || asTrimmedString(input.modelName)
  );
}

function normalizePlatformName(platform: unknown): string {
  return asTrimmedString(platform).toLowerCase();
}

function isClaudeModelName(modelName: unknown): boolean {
  return /(^|[/.\s-])claude([/.\s-]|$)/i.test(asTrimmedString(modelName));
}

/**
 * Codex/Responses turns are often more than five minutes apart, so their
 * translated Claude requests use Anthropic's 1-hour cache TTL (when the
 * upstream is a Claude model). A client that asked to keep its prompt in
 * memory only keeps the default five minutes; other clients keep five too.
 */
function wantsHourCacheTtl(input: {
  modelName: string;
  downstreamFormat: DownstreamFormat | 'responses';
  responsesOriginalBody?: Record<string, unknown>;
  openaiBody: Record<string, unknown>;
}): boolean {
  if (input.downstreamFormat !== 'responses') return false;
  if (!isClaudeModelName(input.modelName)) return false;
  const retention = input.responsesOriginalBody?.prompt_cache_retention
    ?? input.openaiBody.prompt_cache_retention;
  return asTrimmedString(retention) !== 'in_memory';
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

const BLOCKED_PASSTHROUGH_HEADERS = new Set([
  'host',
  'content-type',
  'content-length',
  'accept-encoding',
  'cookie',
  'authorization',
  'x-api-key',
  'x-goog-api-key',
  'sec-websocket-key',
  'sec-websocket-version',
  'sec-websocket-extensions',
]);
const GENERIC_PASSTHROUGH_ALLOWED_HEADERS = new Set([
  'accept',
  'accept-language',
  'conversation-id',
  'conversation_id',
  'openai-beta',
  'originator',
  'session-id',
  'session_id',
  'user-agent',
  'x-codex-beta-features',
  'x-codex-turn-metadata',
  'x-codex-turn-state',
]);
const METAPI_INTERNAL_HEADER_BLOCKLIST = new Set([
  'x-metapi-tester-request',
  'x-metapi-tester-forced-channel-id',
  'x-metapi-responses-websocket-mode',
  'x-metapi-responses-websocket-transport',
]);


function shouldSkipPassthroughHeader(key: string): boolean {
  if (HOP_BY_HOP_HEADERS.has(key) || BLOCKED_PASSTHROUGH_HEADERS.has(key)) return true;
  if (METAPI_INTERNAL_HEADER_BLOCKLIST.has(key)) return true;
  if (key.startsWith('x-metapi-')) return true;
  if (!GENERIC_PASSTHROUGH_ALLOWED_HEADERS.has(key)) return true;
  return false;
}

function extractSafePassthroughHeaders(
  headers?: Record<string, unknown>,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (!key || shouldSkipPassthroughHeader(key)) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractClaudePassthroughHeaders(
  headers?: Record<string, unknown>,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = (
      key.startsWith('anthropic-')
      || key.startsWith('x-claude-')
      || key.startsWith('x-stainless-')
    );
    if (!shouldForward) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractResponsesPassthroughHeaders(
  headers?: Record<string, unknown>,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = (
      key.startsWith('openai-')
      || key.startsWith('x-openai-')
      || key.startsWith('x-stainless-')
      || key.startsWith('chatgpt-')
      || key === 'originator'
    );
    if (!shouldForward) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractCodexPassthroughHeaders(
  headers?: Record<string, unknown>,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = (
      key === 'version'
      || key === 'x-responsesapi-include-timing-metrics'
    );
    if (!shouldForward) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractClaudeBetasFromBody(body: Record<string, unknown>): {
  body: Record<string, unknown>;
  betas: string[];
} {
  const next = { ...body };
  const rawBetas = next.betas;
  delete next.betas;

  if (typeof rawBetas === 'string') {
    return {
      body: next,
      betas: rawBetas.split(',').map((entry) => entry.trim()).filter(Boolean),
    };
  }

  if (Array.isArray(rawBetas)) {
    return {
      body: next,
      betas: rawBetas
        .map((entry) => asTrimmedString(entry))
        .filter(Boolean),
    };
  }

  return {
    body: next,
    betas: [],
  };
}

function stripClaudeMessagesContinuationFields(
  body: Record<string, unknown>,
): Record<string, unknown> {
  const next = { ...body };
  delete next.previous_response_id;
  delete next.prompt_cache_key;
  return next;
}


function ensureStreamAcceptHeader(
  headers: Record<string, string>,
  stream: boolean,
): Record<string, string> {
  if (!stream) return headers;

  const existingAccept = (
    headerValueToString(headers.accept)
    || headerValueToString((headers as Record<string, unknown>).Accept)
  );
  if (existingAccept) return headers;

  return {
    ...headers,
    accept: 'text/event-stream',
  };
}


function ensureCodexClientFingerprintHeaders(
  headers: Record<string, string>,
  sitePlatform: string,
): Record<string, string> {
  if (!isCodexGatedPlatform(sitePlatform)) return headers;

  // Do NOT early-return on an existing codex-like UA/originator: a partial
  // fingerprint (e.g. custom_headers with only user-agent + originator) would
  // still be rejected by upstream "only allows Codex official clients" checks.
  // Always rebuild the complete Codex CLI header signature (Originator,
  // Version, Session_id, Conversation_id, User-Agent, Connection, …). The
  // builder preserves any existing UA/version it can, then fills the rest.
  const codexHeaders = buildCodexRuntimeHeaders({
    baseHeaders: headers,
    stream: headerValueToString(headers.accept)?.includes('text/event-stream') ?? true,
    // Some sub2api/new-api upstreams check x-codex-beta-features to distinguish
    // official Codex clients from generic OpenAI-compat callers. Carry over
    // any existing value (e.g. from a codex CLI client) or default to the
    // current Codex CLI value so that converted chat→responses calls pass.
    codexBetaFeatures: getInputHeader(headers, 'x-codex-beta-features') || 'cookie_auth_2025_05_08',
    // This path only exists for chat→responses conversion on codex-gated
    // platforms (sub2api/new-api/openai). Downstream clients are generic
    // OpenAI-compat SDKs (OpenAI/Python, curl, openai-node, …) whose UA would
    // betray the request as a non-Codex client and trip the upstream
    // "This account only allows Codex official clients" check. Always force the
    // Codex CLI UA over any downstream UA.
    userAgentOverride: CODEX_CLI_USER_AGENT,
  });
  const next = { ...headers };
  for (const key of [
    'Originator',
    'Version',
    'Session_id',
    'Conversation_id',
    'User-Agent',
    'Connection',
    'OpenAI-Beta',
    'x-codex-beta-features',
  ]) {
    if (codexHeaders[key]) next[key] = codexHeaders[key];
  }
  // Conversation_id must always be present for full Codex client fingerprint.
  // When no continuity key is available, fall back to the session ID.
  if (!next['Conversation_id'] && next['Session_id']) {
    next['Conversation_id'] = next['Session_id'];
  }
  // Codex official clients always send openai-beta: responses=experimental.
  // Use lowercase key to match real Codex CLI wire format.
  if (!getInputHeader(next, 'openai-beta') && !getInputHeader(next, 'OpenAI-Beta')) {
    next['openai-beta'] = 'responses=experimental';
  }
  delete next['user-agent'];
  delete next.originator;
  return next;
}

function ensureResponsesAcceptHeader(
  headers: Record<string, string>,
  input: {
    stream: boolean;
    sitePlatform?: string;
  },
): Record<string, string> {
  const nextHeaders = { ...headers };
  delete (nextHeaders as Record<string, unknown>).Accept;
  delete (nextHeaders as Record<string, unknown>).accept;

  if (input.stream) {
    return {
      ...nextHeaders,
      accept: 'text/event-stream',
    };
  }
  if (normalizePlatformName(input.sitePlatform) === 'sub2api') {
    return {
      ...nextHeaders,
      accept: 'application/json',
    };
  }
  return headers;
}

function normalizeResponsesFallbackChatFunctionTool(rawTool: unknown): Record<string, unknown> | null {
  if (!isRecord(rawTool)) return null;
  if (asTrimmedString(rawTool.type).toLowerCase() !== 'function') return null;

  if (isRecord(rawTool.function)) {
    const name = asTrimmedString(rawTool.function.name);
    if (!name) return null;
    return {
      ...rawTool,
      type: 'function',
      function: {
        ...rawTool.function,
        name,
      },
    };
  }

  const name = asTrimmedString(rawTool.name);
  if (!name) return null;

  const fn: Record<string, unknown> = { name };
  const description = asTrimmedString(rawTool.description);
  if (description) fn.description = description;
  if (rawTool.parameters !== undefined) fn.parameters = rawTool.parameters;
  if (rawTool.strict !== undefined) fn.strict = rawTool.strict;

  return {
    type: 'function',
    function: fn,
  };
}

function normalizeResponsesFallbackChatToolChoice(
  rawToolChoice: unknown,
  allowedToolNames: Set<string>,
): unknown {
  if (rawToolChoice === undefined) return undefined;

  if (typeof rawToolChoice === 'string') {
    const normalized = rawToolChoice.trim().toLowerCase();
    if (normalized === 'none') return 'none';
    if (allowedToolNames.size <= 0) return undefined;
    if (normalized === 'auto' || normalized === 'required') return normalized;
    return undefined;
  }

  if (!isRecord(rawToolChoice)) return undefined;
  if (asTrimmedString(rawToolChoice.type).toLowerCase() !== 'function') return undefined;

  const nestedFunction = isRecord(rawToolChoice.function) ? rawToolChoice.function : null;
  const name = asTrimmedString(nestedFunction?.name ?? rawToolChoice.name);
  if (!name || !allowedToolNames.has(name)) return undefined;

  return {
    type: 'function',
    function: {
      ...(nestedFunction || {}),
      name,
    },
  };
}

function sanitizeResponsesFallbackChatBody(
  body: Record<string, unknown>,
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...body };
  const normalizedTools = Array.isArray(body.tools)
    ? body.tools
      .map((tool) => normalizeResponsesFallbackChatFunctionTool(tool))
      .filter((tool): tool is Record<string, unknown> => !!tool)
    : [];

  if (normalizedTools.length > 0) {
    next.tools = normalizedTools;
  } else {
    delete next.tools;
  }

  const allowedToolNames = new Set(
    normalizedTools
      .map((tool) => (
        isRecord(tool.function)
          ? asTrimmedString(tool.function.name)
          : ''
      ))
      .filter((name) => name.length > 0),
  );
  const normalizedToolChoice = normalizeResponsesFallbackChatToolChoice(
    body.tool_choice,
    allowedToolNames,
  );
  if (normalizedToolChoice !== undefined) {
    next.tool_choice = normalizedToolChoice;
  } else {
    delete next.tool_choice;
  }

  return next;
}


function normalizeSub2ApiResponsesBodyForProxy(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  if (sitePlatform !== 'sub2api') return body;
  return {
    ...body,
    store: false,
  };
}

export function buildUpstreamEndpointRequest(input: {
  endpoint: UpstreamEndpoint;
  modelName: string;
  stream: boolean;
  tokenValue: string;
  oauthProvider?: string;
  oauthProjectId?: string;
  sitePlatform?: string;
  siteUrl?: string;
  openaiBody: Record<string, unknown>;
  downstreamFormat: DownstreamFormat | 'responses';
  claudeOriginalBody?: Record<string, unknown>;
  forceNormalizeClaudeBody?: boolean;
  responsesOriginalBody?: Record<string, unknown>;
  downstreamHeaders?: Record<string, unknown>;
  providerHeaders?: Record<string, string>;
  codexSessionCacheKey?: string | null;
  codexExplicitSessionId?: string | null;
}): {
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  runtime?: {
    executor: 'default' | 'codex' | 'gemini-native' | 'gemini-cli' | 'antigravity' | 'claude';
    modelName?: string;
    stream?: boolean;
    oauthProjectId?: string | null;
    action?: 'generateContent' | 'streamGenerateContent' | 'countTokens';
  };
} {
  const sitePlatform = normalizePlatformName(input.sitePlatform);
  const providerProfile = resolveProviderProfile(sitePlatform);
  const isClaudeUpstream = sitePlatform === 'claude';
  const isGeminiUpstream = sitePlatform === 'gemini';
  const isGeminiCliUpstream = sitePlatform === 'gemini-cli';
  const isAntigravityUpstream = sitePlatform === 'antigravity';
  const isInternalGeminiUpstream = isGeminiCliUpstream || isAntigravityUpstream;
  const isClaudeOauthUpstream = isClaudeUpstream && input.oauthProvider === 'claude';

  const hasAssistantToolCallHistory = (body: Record<string, unknown>): boolean => {
    const messages = Array.isArray(body.messages) ? body.messages : [];
    return messages.some((message) => (
      isRecord(message)
      && asTrimmedString(message.role).toLowerCase() === 'assistant'
      && Array.isArray(message.tool_calls)
      && message.tool_calls.length > 0
    ));
  };

  const resolveGeminiNativeEndpointPath = (stream: boolean): string => {
    const normalizedModel = asTrimmedString(input.modelName).replace(/^models\//, '');
    const encodedModel = normalizedModel
      .split('/')
      .map((segment) => encodeURIComponent(segment))
      .join('/');
    return stream
      ? `/v1beta/models/${encodedModel}:streamGenerateContent?alt=sse`
      : `/v1beta/models/${encodedModel}:generateContent`;
  };

  const resolveGeminiEndpointPath = (endpoint: UpstreamEndpoint): string => {
    const normalizedSiteUrl = asTrimmedString(input.siteUrl).toLowerCase();
    const openAiCompatBase = /\/openai(?:\/|$)/.test(normalizedSiteUrl);
    if (openAiCompatBase) {
      return endpoint === 'responses'
        ? '/responses'
        : '/chat/completions';
    }
    return endpoint === 'responses'
      ? '/v1beta/openai/responses'
      : '/v1beta/openai/chat/completions';
  };

  // 仅导入型 OAuth 平台（9router 对齐）：chat 端点 = siteUrl + 特判后缀。
  // 9router transport.baseUrl 语义是完整 chat 端点，MetAPI site.url 记录其 base。
  const IMPORT_ONLY_ENDPOINT_PATHS: Record<string, Record<UpstreamEndpoint, string>> = {
    kilocode: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
    cline: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
    clinepass: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
    trae: { chat: '', messages: '', responses: '' },
    iflow: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
    grok: { chat: '/responses', messages: '/responses', responses: '/responses' },
    github: { chat: '/chat/completions', messages: '/chat/completions', responses: '/responses' },
    kimi: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
    xai: { chat: '/chat/completions', messages: '/chat/completions', responses: '/chat/completions' },
  };

  const resolveEndpointPath = (endpoint: UpstreamEndpoint): string => {
    if (isGeminiUpstream) {
      return resolveGeminiEndpointPath(endpoint);
    }

    if (IMPORT_ONLY_ENDPOINT_PATHS[sitePlatform]) {
      return IMPORT_ONLY_ENDPOINT_PATHS[sitePlatform]![endpoint];
    }

    if (sitePlatform === 'openai') {
      if (endpoint === 'messages') return '/v1/messages';
      if (endpoint === 'responses') return '/v1/responses';
      return '/v1/chat/completions';
    }

    if (sitePlatform === 'codex') {
      return '/responses';
    }

    if (sitePlatform === 'gemini-cli' || sitePlatform === 'antigravity') {
      return input.stream
        ? '/v1internal:streamGenerateContent?alt=sse'
        : '/v1internal:generateContent';
    }

    if (sitePlatform === 'claude') {
      return '/v1/messages';
    }

    if (endpoint === 'messages') return '/v1/messages';
    if (endpoint === 'responses') return '/v1/responses';
    return '/v1/chat/completions';
  };

  const passthroughHeaders = extractSafePassthroughHeaders(input.downstreamHeaders);
  const codexPassthroughHeaders = sitePlatform === 'codex'
    ? extractCodexPassthroughHeaders(input.downstreamHeaders)
    : {};
  const commonHeaders: Record<string, string> = {
    ...passthroughHeaders,
    ...codexPassthroughHeaders,
    'Content-Type': 'application/json',
    ...(input.providerHeaders || {}),
  };
  if (!isClaudeUpstream && input.tokenValue.trim()) {
    commonHeaders.Authorization = `Bearer ${input.tokenValue}`;
  }

  const stripGeminiUnsupportedFields = (body: Record<string, unknown>) => {
    const next = { ...body };
    if (isGeminiUpstream || isInternalGeminiUpstream) {
      for (const key of [
        'frequency_penalty',
        'presence_penalty',
        'logit_bias',
        'logprobs',
        'top_logprobs',
        'store',
      ]) {
        delete next[key];
      }
    }
    return next;
  };

  const openaiBody = stripGeminiUnsupportedFields(input.openaiBody);
  const runtime = {
    executor: (
      sitePlatform === 'codex'
        ? 'codex'
        : sitePlatform === 'gemini-cli'
          ? 'gemini-cli'
          : sitePlatform === 'antigravity'
            ? 'antigravity'
            : sitePlatform === 'claude'
              ? 'claude'
              : 'default'
    ) as 'default' | 'codex' | 'gemini-native' | 'gemini-cli' | 'antigravity' | 'claude',
    modelName: input.modelName,
    stream: input.stream,
    oauthProjectId: asTrimmedString(input.oauthProjectId) || null,
  };
  const requestedModelForPayloadRules = resolveRequestedModelForPayloadRules(input);
  const applyConfiguredPayloadRules = <T extends Record<string, unknown>>(body: T): T => (
    applyPayloadRules({
      rules: config.payloadRules,
      payload: body,
      modelName: input.modelName,
      requestedModel: requestedModelForPayloadRules,
      protocol: sitePlatform,
    }) as T
  );

  if (isInternalGeminiUpstream) {
    const instructions = (
      input.downstreamFormat === 'responses'
      && typeof input.responsesOriginalBody?.instructions === 'string'
    )
      ? input.responsesOriginalBody.instructions
      : undefined;
    const geminiRequest = buildGeminiGenerateContentRequestFromOpenAi({
      body: openaiBody,
      modelName: input.modelName,
      instructions,
    });
    const configuredGeminiRequest = applyConfiguredPayloadRules(geminiRequest);
    if (!providerProfile) {
      throw new Error(`missing provider profile for platform: ${sitePlatform}`);
    }
    return providerProfile.prepareRequest({
      endpoint: input.endpoint,
      modelName: input.modelName,
      stream: input.stream,
      tokenValue: input.tokenValue,
      oauthProvider: input.oauthProvider,
      oauthProjectId: input.oauthProjectId,
      sitePlatform,
      baseHeaders: commonHeaders,
      providerHeaders: input.providerHeaders,
      body: configuredGeminiRequest,
      action: input.stream ? 'streamGenerateContent' : 'generateContent',
    });
  }

  if (isGeminiUpstream && input.endpoint === 'chat' && hasAssistantToolCallHistory(openaiBody)) {
    const geminiRequest = buildGeminiGenerateContentRequestFromOpenAi({
      body: openaiBody,
      modelName: input.modelName,
    });
    const configuredGeminiRequest = applyConfiguredPayloadRules(geminiRequest);
    const action = input.stream ? 'streamGenerateContent' : 'generateContent';
    return {
      path: resolveGeminiNativeEndpointPath(input.stream),
      headers: ensureStreamAcceptHeader(commonHeaders, input.stream),
      body: configuredGeminiRequest,
      runtime: {
        executor: 'gemini-native',
        modelName: input.modelName,
        stream: input.stream,
        oauthProjectId: null,
        action,
      },
    };
  }

  if (input.endpoint === 'messages') {
    const claudeHeaders = input.downstreamFormat === 'claude'
      ? extractClaudePassthroughHeaders(input.downstreamHeaders)
      : {};
    const anthropicVersion = (
      claudeHeaders['anthropic-version']
      || '2023-06-01'
    );
    const nativeClaudeBody = (
      input.downstreamFormat === 'claude'
      && input.claudeOriginalBody
      && input.forceNormalizeClaudeBody !== true
    )
      ? {
        ...stripClaudeMessagesContinuationFields(input.claudeOriginalBody),
        model: input.modelName,
        stream: input.stream,
      }
      : null;
    const normalizedClaudeBody = (
      input.downstreamFormat === 'claude'
      && input.claudeOriginalBody
      && input.forceNormalizeClaudeBody === true
    )
      ? sanitizeAnthropicMessagesBody({
        ...stripClaudeMessagesContinuationFields(input.claudeOriginalBody),
        model: input.modelName,
        stream: input.stream,
      }, { preserveClientCacheControls: true })
      : null;
    const sanitizedBody = nativeClaudeBody
      ?? normalizedClaudeBody
      ?? sanitizeAnthropicMessagesBody(
        convertOpenAiBodyToAnthropicMessagesBody(openaiBody, input.modelName, input.stream),
        {
          cacheControlTtl: wantsHourCacheTtl({
            modelName: input.modelName,
            downstreamFormat: input.downstreamFormat,
            responsesOriginalBody: input.responsesOriginalBody,
            openaiBody,
          }) ? '1h' : '5m',
        },
      );
    // Claude Code's billing line changes every turn. On a non-Claude model it
    // is just the prompt's first bytes, so every turn would miss the vendor's
    // prefix cache. Keep it only where Anthropic reads it as metadata.
    const cacheStableClaudeBody = input.downstreamFormat === 'claude' && !isClaudeModelName(input.modelName)
      ? stripClaudeBillingHeaderLine(sanitizedBody)
      : sanitizedBody;
    const configuredClaudeBody = applyConfiguredPayloadRules(cacheStableClaudeBody);

    if (providerProfile?.id === 'claude') {
      return providerProfile.prepareRequest({
        endpoint: 'messages',
        modelName: input.modelName,
        stream: input.stream,
        tokenValue: input.tokenValue,
        oauthProvider: input.oauthProvider,
        oauthProjectId: input.oauthProjectId,
        sitePlatform,
        baseHeaders: commonHeaders,
        claudeHeaders,
        body: configuredClaudeBody,
      });
    }

    let headers = buildClaudeRuntimeHeaders({
      baseHeaders: commonHeaders,
      claudeHeaders,
      anthropicVersion,
      stream: input.stream,
      isClaudeOauthUpstream,
      tokenValue: input.tokenValue,
    });
    // Identity follows the face: the Anthropic Messages face carries the
    // Claude Code client package (buildClaudeRuntimeHeaders) and nothing else.
    // Codex-gated platforms get the Codex fingerprint on the responses face.
    return {
      path: resolveEndpointPath('messages'),
      headers,
      body: configuredClaudeBody,
      runtime,
    };
  }

  if (input.endpoint === 'responses') {
    const responsesWebsocketTransport = getInputHeader(
      input.downstreamHeaders,
      'x-metapi-responses-websocket-transport',
    ) === '1';
    const websocketMode = Object.entries(input.downstreamHeaders || {}).find(([rawKey]) => rawKey.trim().toLowerCase() === 'x-metapi-responses-websocket-mode');
    const preserveWebsocketIncrementalMode = asTrimmedString(websocketMode?.[1]).toLowerCase() === 'incremental';
    const responsesHeaders = input.downstreamFormat === 'responses'
      ? extractResponsesPassthroughHeaders(input.downstreamHeaders)
      : {};
    const rawBody = (
      input.downstreamFormat === 'responses' && input.responsesOriginalBody
        ? {
          ...stripGeminiUnsupportedFields(input.responsesOriginalBody),
          model: input.modelName,
          stream: input.stream,
        }
        : convertOpenAiBodyToResponsesBodyViaTransformer(openaiBody, input.modelName, input.stream)
    );
    const sanitizedResponsesBody = sanitizeResponsesBodyForProxyViaTransformer(rawBody, input.modelName, input.stream);
    if (preserveWebsocketIncrementalMode && rawBody.generate === false) {
      sanitizedResponsesBody.generate = false;
    }
    // Codex-gated platforms get the safe Codex-client body normalization
    // (strip chat-only fields such as stream_options, ensure top-level
    // instructions) inside normalizeCodexResponsesBodyForProxy; native codex
    // platforms get the full treatment. No site toggle is involved: identity
    // follows the protocol face.
    const body = normalizeCodexResponsesBodyForProxy(
      sanitizedResponsesBody,
      sitePlatform,
    );
    const configuredResponsesBody = normalizeCodexResponsesBodyForProxy(
      normalizeSub2ApiResponsesBodyForProxy(
        applyConfiguredPayloadRules(body),
        sitePlatform,
      ),
      sitePlatform,
    );

    if (sitePlatform === 'codex') {
      if (providerProfile?.id !== 'codex') {
        throw new Error(`missing codex provider profile for platform: ${sitePlatform}`);
      }
      return providerProfile.prepareRequest({
        endpoint: 'responses',
        modelName: input.modelName,
        stream: input.stream,
        tokenValue: input.tokenValue,
        oauthProvider: input.oauthProvider,
        oauthProjectId: input.oauthProjectId,
        sitePlatform,
        baseHeaders: {
          ...commonHeaders,
          ...responsesHeaders,
        },
        providerHeaders: input.providerHeaders,
        codexSessionCacheKey: input.codexSessionCacheKey,
        codexExplicitSessionId: input.codexExplicitSessionId,
        responsesWebsocketTransport,
        body: configuredResponsesBody,
      });
    }

    let headers = ensureResponsesAcceptHeader({
      ...commonHeaders,
      ...responsesHeaders,
    }, {
      stream: input.stream,
      sitePlatform,
    });
    // Some NewAPI Codex-gated gateways reject non-Codex clients at nginx/app layer.
    // If neither the client nor site supplied a Codex-like UA/originator, inject a
    // conservative Codex CLI fingerprint so converted chat→responses calls work.
    headers = ensureCodexClientFingerprintHeaders(headers, sitePlatform);
    // The group-level Codex gate checks the body too: version header, x-codex-*
    // identifiers, include and store each still 403 "This group only allows
    // Codex clients"; a present prompt_cache_key is what passes it. Mirror the
    // session id the fingerprint headers already carry.
    const gatedBody = (
      isCodexGroupGatedPlatform(sitePlatform)
      && configuredResponsesBody.prompt_cache_key === undefined
      && typeof headers.Session_id === 'string'
    )
      ? { ...configuredResponsesBody, prompt_cache_key: headers.Session_id }
      : configuredResponsesBody;
    return {
      path: resolveEndpointPath('responses'),
      headers,
      body: gatedBody,
      runtime,
    };
  }

  let headers = ensureStreamAcceptHeader(commonHeaders, input.stream);
  // Identity follows the face: /v1/chat/completions goes out as a plain
  // OpenAI-compatible caller — no Codex/Claude client package is stamped.
  const chatBody: Record<string, unknown> = {
    ...openaiBody,
    model: input.modelName,
    stream: input.stream,
  };
  // Ask OpenAI-compatible upstreams for the final usage frame on streams
  // (stream_options.include_usage — the de-facto gateway default, e.g. new-api's
  // FORCE_STREAM_OPTION). An explicit downstream value is preserved; per-site
  // payload rules still apply below.
  if (input.stream === true && config.streamIncludeUsageEnabled) {
    const existingStreamOptions = isRecord(chatBody.stream_options) ? chatBody.stream_options : null;
    if (!existingStreamOptions || existingStreamOptions.include_usage === undefined) {
      chatBody.stream_options = { ...(existingStreamOptions ?? {}), include_usage: true };
    }
  }
  const configuredChatBody = applyConfiguredPayloadRules(
    input.downstreamFormat === 'responses'
      ? sanitizeResponsesFallbackChatBody(chatBody)
      : chatBody,
  );
  return {
    path: resolveEndpointPath('chat'),
    headers,
    body: configuredChatBody,
    runtime,
  };
}

export function buildClaudeCountTokensUpstreamRequest(input: {
  modelName: string;
  tokenValue: string;
  oauthProvider?: string;
  sitePlatform?: string;
  claudeBody: Record<string, unknown>;
  downstreamHeaders?: Record<string, unknown>;
}): {
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  runtime: {
    executor: 'claude';
    modelName: string;
    stream: false;
    action: 'countTokens';
  };
} {
  const sitePlatform = normalizePlatformName(input.sitePlatform);
  const claudeHeaders = extractClaudePassthroughHeaders(input.downstreamHeaders);
  const { body: bodyWithoutBetas, betas } = extractClaudeBetasFromBody({
    ...stripClaudeMessagesContinuationFields(input.claudeBody),
    model: input.modelName,
  });
  const sanitizedBody = sanitizeAnthropicMessagesBody(bodyWithoutBetas);
  delete sanitizedBody.max_tokens;
  delete sanitizedBody.maxTokens;
  delete sanitizedBody.stream;
  const providerProfile = resolveProviderProfile(sitePlatform);
  const mergedBetas = [
    ...asTrimmedString(claudeHeaders['anthropic-beta'])
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean),
    ...betas,
  ];
  const effectiveClaudeHeaders: Record<string, string> = {
    ...claudeHeaders,
    ...(mergedBetas.length > 0
      ? { 'anthropic-beta': Array.from(new Set(mergedBetas)).join(',') }
      : {}),
  };

  if (providerProfile?.id === 'claude') {
    const prepared = providerProfile.prepareRequest({
      endpoint: 'messages',
      modelName: input.modelName,
      stream: false,
      tokenValue: input.tokenValue,
      oauthProvider: input.oauthProvider,
      sitePlatform,
      baseHeaders: {
        'Content-Type': 'application/json',
      },
      claudeHeaders: effectiveClaudeHeaders,
      body: sanitizedBody,
      action: 'countTokens',
    });

    return {
      path: prepared.path,
      headers: prepared.headers,
      body: prepared.body,
      runtime: {
        executor: 'claude',
        modelName: input.modelName,
        stream: false,
        action: 'countTokens',
      },
    };
  }

  const anthropicVersion = (
    effectiveClaudeHeaders['anthropic-version']
    || '2023-06-01'
  );
  const isClaudeOauthUpstream = sitePlatform === 'claude' && input.oauthProvider === 'claude';
  const headers = buildClaudeRuntimeHeaders({
    baseHeaders: {
      'Content-Type': 'application/json',
    },
    claudeHeaders: effectiveClaudeHeaders,
    anthropicVersion,
    stream: false,
    isClaudeOauthUpstream,
    tokenValue: input.tokenValue,
  });

  return {
    path: '/v1/messages/count_tokens?beta=true',
    headers,
    body: sanitizedBody,
    runtime: {
      executor: 'claude',
      modelName: input.modelName,
      stream: false,
      action: 'countTokens',
    },
  };
}
