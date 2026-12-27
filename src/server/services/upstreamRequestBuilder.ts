import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import type { ProviderRuntimeDescriptor } from '../proxy-core/providers/types.js';
import { asTrimmedString, isNonNullObject } from '../shared/values.js';
import { headerValueToString, getInputHeader, isCredentialHeader, isHopByHopHeader, withoutConnectionHeaders } from '../shared/headers.js';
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
import {
  convertOpenAiBodyToAnthropicMessagesBody,
  sanitizeAnthropicMessagesBody,
} from '../transformers/anthropic/messages/conversion.js';
import {
  buildGeminiGenerateContentRequestFromOpenAi,
} from '../transformers/gemini/generate-content/requestBridge.js';
import {
  buildClaudeRuntimeHeaders,
  extractCodexResponsesIdentity,
} from '../proxy-core/providers/headerUtils.js';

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
    || input.modelName.trim()
  );
}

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
// 协议前缀只放行客户端元数据，不能据此转发下游的认证和来源信息。
function isPrivateProtocolHeader(key: string) {
  return isCredentialHeader(key) || /-(?:forwarded(?:-for)?|real-ip|connecting-ip)$/.test(key);
}

function shouldSkipPassthroughHeader(key: string): boolean {
  if (isHopByHopHeader(key) || BLOCKED_PASSTHROUGH_HEADERS.has(key)) return true;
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
  includeProtocolHeaders = true,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  const userAgent = getInputHeader(headers, 'user-agent');
  if (userAgent?.toLowerCase().startsWith('claude-cli/')) {
    forwarded['user-agent'] = userAgent;
    const app = getInputHeader(headers, 'x-app');
    if (app) forwarded['x-app'] = app;
  }
  if (!includeProtocolHeaders) return forwarded;
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = (
      key.startsWith('anthropic-')
      || key.startsWith('x-claude-')
      || key.startsWith('x-stainless-')
    );
    if (!shouldForward || isPrivateProtocolHeader(key)) continue;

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
    if (!shouldForward || isPrivateProtocolHeader(key)) continue;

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

// 保留客户端显式提交的端到端标识，不借用提供方生成的客户端身份。
const originalIdentityHeaders = new Set([
  'x-app', 'x-client-request-id', 'x-claude-code-session-id', 'anthropic-version', 'anthropic-beta',
  'anthropic-dangerous-direct-browser-access', 'x-codex-exclude', 'x-codex-exclude-stream-fields',
  'openai-version', 'openai-organization', 'openai-project', 'x-goog-api-client', 'x-goog-user-project',
  'x-stainless-arch', 'x-stainless-lang', 'x-stainless-os', 'x-stainless-package-version',
  'x-stainless-retry-count', 'x-stainless-runtime', 'x-stainless-runtime-version', 'x-stainless-timeout',
  'x-stainless-helper-method', 'x-stainless-async', 'x-stainless-read-timeout',
]);

export function buildOriginalRequestHeaders(
  source: Record<string, unknown>,
  protocol: string,
  tokenValue: string,
): Record<string, string> {
  const safe = withoutConnectionHeaders(source);
  const result = {
    ...extractSafePassthroughHeaders(safe),
    ...(protocol === 'responses' ? { ...extractCodexResponsesIdentity(safe), ...extractCodexPassthroughHeaders(safe) } : {}),
  };
  for (const [key, rawValue] of Object.entries(safe)) {
    const value = headerValueToString(rawValue);
    if (value && originalIdentityHeaders.has(key.toLowerCase())) result[key.toLowerCase()] = value;
  }
  result['content-type'] = 'application/json';
  if (protocol === 'messages') {
    result['anthropic-version'] ??= '2023-06-01';
    result['x-api-key'] = tokenValue;
  } else if (protocol !== 'gemini') {
    result.authorization = `Bearer ${tokenValue}`;
  }
  return result;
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
  if (normalizePlatformAlias(input.sitePlatform) === 'sub2api') {
    return {
      ...nextHeaders,
      accept: 'application/json',
    };
  }
  return headers;
}

function normalizeResponsesFallbackChatFunctionTool(rawTool: unknown): Record<string, unknown> | null {
  if (!isNonNullObject(rawTool)) return null;
  if (asTrimmedString(rawTool.type).toLowerCase() !== 'function') return null;

  if (isNonNullObject(rawTool.function)) {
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

  if (!isNonNullObject(rawToolChoice)) return undefined;
  if (asTrimmedString(rawToolChoice.type).toLowerCase() !== 'function') return undefined;

  const nestedFunction = isNonNullObject(rawToolChoice.function) ? rawToolChoice.function : null;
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
        isNonNullObject(tool.function)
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
  siteId?: number;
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
  runtime?: ProviderRuntimeDescriptor;
} {
  const sitePlatform = normalizePlatformAlias(input.sitePlatform);
  const providerProfile = resolveProviderProfile(sitePlatform);
  const isClaudeUpstream = sitePlatform === 'claude';
  const isGeminiUpstream = sitePlatform === 'gemini';
  const isAntigravityUpstream = sitePlatform === 'antigravity';
  const isClaudeOauthUpstream = isClaudeUpstream && input.oauthProvider === 'claude';

  const hasAssistantToolCallHistory = (body: Record<string, unknown>): boolean => {
    const messages = Array.isArray(body.messages) ? body.messages : [];
    return messages.some((message) => (
      isNonNullObject(message)
      && asTrimmedString(message.role).toLowerCase() === 'assistant'
      && Array.isArray(message.tool_calls)
      && message.tool_calls.length > 0
    ));
  };

  const resolveGeminiNativeEndpointPath = (stream: boolean): string => {
    if (input.siteUrl) {
      let parsedSiteUrl: URL;
      try {
        parsedSiteUrl = new URL(input.siteUrl);
      } catch {
        throw new Error('Gemini native API requires a valid HTTPS site URL');
      }
      if (parsedSiteUrl.protocol !== 'https:') {
        throw new Error('Gemini native API requires an HTTPS site URL');
      }
    }
    const normalizedModel = input.modelName.trim().replace(/^models\//, '');
    const encodedModel = normalizedModel
      .split('/')
      .map((segment) => encodeURIComponent(segment))
      .join('/');
    const params = new URLSearchParams();
    if (stream) params.set('alt', 'sse');
    // Gemini's native API-key authentication is query based. The compatibility
    // path normally uses an OpenAI-style bearer header, but this fallback is
    // dispatched to /v1beta/models and must carry the key explicitly.
    params.set('key', input.tokenValue);
    const suffix = params.toString();
    return `${stream
      ? `/v1beta/models/${encodedModel}:streamGenerateContent`
      : `/v1beta/models/${encodedModel}:generateContent`}${suffix ? `?${suffix}` : ''}`;
  };

  const resolveGeminiEndpointPath = (endpoint: UpstreamEndpoint): string => {
    const normalizedSiteUrl = input.siteUrl?.trim().toLowerCase() ?? '';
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

  const resolveEndpointPath = (endpoint: UpstreamEndpoint): string => {
    if (isGeminiUpstream) {
      return resolveGeminiEndpointPath(endpoint);
    }

    if (sitePlatform === 'openai') {
      if (endpoint === 'messages') return '/v1/messages';
      if (endpoint === 'responses') return '/v1/responses';
      return '/v1/chat/completions';
    }

    if (sitePlatform === 'codex') {
      return '/responses';
    }

    if (sitePlatform === 'claude') {
      return '/v1/messages';
    }

    if (endpoint === 'messages') return '/v1/messages';
    if (endpoint === 'responses') return '/v1/responses';
    return '/v1/chat/completions';
  };

  const downstreamHeaders = withoutConnectionHeaders(input.downstreamHeaders);
  const passthroughHeaders = extractSafePassthroughHeaders(downstreamHeaders);
  const codexPassthroughHeaders = sitePlatform === 'codex'
    ? extractCodexPassthroughHeaders(downstreamHeaders)
    : {};
  const commonHeaders: Record<string, string> = {
    ...passthroughHeaders,
    ...codexPassthroughHeaders,
    ...(input.endpoint === 'responses' ? extractCodexResponsesIdentity(downstreamHeaders) : {}),
    'Content-Type': 'application/json',
    ...(input.providerHeaders || {}),
  };
  if (!isClaudeUpstream) {
    commonHeaders.Authorization = `Bearer ${input.tokenValue}`;
  }

  const stripGeminiUnsupportedFields = (body: Record<string, unknown>) => {
    const next = { ...body };
    if (isGeminiUpstream || isAntigravityUpstream) {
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
  const runtime: ProviderRuntimeDescriptor = {
    executor: providerProfile?.id ?? 'default',
    modelName: input.modelName,
    stream: input.stream,
    oauthProjectId: input.oauthProjectId?.trim() || null,
  };
  const requestedModelForPayloadRules = resolveRequestedModelForPayloadRules(input);
  const applyConfiguredPayloadRules = <T extends Record<string, unknown>>(body: T): T => (
    applyPayloadRules({
      rules: config.payloadRules,
      payload: body,
      modelName: input.modelName,
      requestedModel: requestedModelForPayloadRules,
      protocol: input.sitePlatform,
      siteId: input.siteId,
    }) as T
  );

  if (isAntigravityUpstream) {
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
    const nativeHeaders = { ...ensureStreamAcceptHeader(commonHeaders, input.stream) };
    // Do not send the compatibility bearer credential to the native endpoint;
    // the API key in the query string above is the canonical Gemini auth mode.
    delete nativeHeaders.Authorization;
    return {
      path: resolveGeminiNativeEndpointPath(input.stream),
      headers: nativeHeaders,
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
    const claudeHeaders = extractClaudePassthroughHeaders(downstreamHeaders, input.downstreamFormat === 'claude');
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
      })
      : null;
    const sanitizedBody = nativeClaudeBody
      ?? normalizedClaudeBody
      ?? sanitizeAnthropicMessagesBody(
        convertOpenAiBodyToAnthropicMessagesBody(openaiBody, input.modelName, input.stream),
      );
    const configuredClaudeBody = applyConfiguredPayloadRules(sanitizedBody);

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

    const headers = buildClaudeRuntimeHeaders({
      baseHeaders: commonHeaders,
      claudeHeaders,
      anthropicVersion,
      stream: input.stream,
      isClaudeOauthUpstream,
      tokenValue: input.tokenValue,
    });

    return {
      path: resolveEndpointPath('messages'),
      headers,
      body: configuredClaudeBody,
      runtime,
    };
  }

  if (input.endpoint === 'responses') {
    const responsesWebsocketTransport = getInputHeader(
      downstreamHeaders,
      'x-metapi-responses-websocket-transport',
    ) === '1';
    const websocketMode = Object.entries(downstreamHeaders).find(([rawKey]) => rawKey.trim().toLowerCase() === 'x-metapi-responses-websocket-mode');
    const preserveWebsocketIncrementalMode = asTrimmedString(websocketMode?.[1]).toLowerCase() === 'incremental';
    const responsesHeaders = input.downstreamFormat === 'responses'
      ? extractResponsesPassthroughHeaders(downstreamHeaders)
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

    const headers = ensureResponsesAcceptHeader({
      ...commonHeaders,
      ...responsesHeaders,
    }, {
      stream: input.stream,
      sitePlatform,
    });
    return {
      path: resolveEndpointPath('responses'),
      headers,
      body: configuredResponsesBody,
      runtime,
    };
  }

  const headers = ensureStreamAcceptHeader(commonHeaders, input.stream);
  const chatBody = {
    ...openaiBody,
    model: input.modelName,
    stream: input.stream,
  };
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
  const sitePlatform = normalizePlatformAlias(input.sitePlatform);
  const claudeHeaders = extractClaudePassthroughHeaders(withoutConnectionHeaders(input.downstreamHeaders));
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
  const effectiveClaudeHeaders = {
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
