import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import type { ProxyProtocol } from '../../shared/proxyLogMeta.js';
import type { ProviderRuntimeDescriptor } from '../proxy-core/providers/types.js';
import { asTrimmedString, isNonNullObject, isRecord } from '../shared/values.js';
import { headerValueToString, getInputHeader, isCredentialHeader, isHopByHopHeader, withoutConnectionHeaders } from '../shared/headers.js';
import { getContentDecoder } from '../shared/contentEncoding.js';
import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { resolveProviderProfile } from '../proxy-core/providers/registry.js';
import { config } from '../config.js';
import { applyPayloadRules } from './payloadRules.js';
import type { DownstreamFormat } from '../transformers/shared/normalized.js';
import {
  convertOpenAiBodyToResponsesBody as convertOpenAiBodyToResponsesBodyViaTransformer,
  sanitizeResponsesBodyForProxy as sanitizeResponsesBodyForProxyViaTransformer,
} from '../transformers/openai/responses/conversion.js';
import { applyResponsesStorePolicy, normalizeCodexResponsesBodyForProxy } from '../transformers/openai/responses/codexCompatibility.js';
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
const COMMON_CLIENT_HEADERS = new Set(['accept', 'accept-language', 'user-agent']);
const GENERIC_PASSTHROUGH_ALLOWED_HEADERS = new Set([
  ...COMMON_CLIENT_HEADERS,
  'conversation-id',
  'conversation_id',
  'openai-beta',
  'originator',
  'session-id',
  'session_id',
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

function shouldSkipPassthroughHeader(key: string, allowed: ReadonlySet<string>): boolean {
  if (isHopByHopHeader(key) || BLOCKED_PASSTHROUGH_HEADERS.has(key)) return true;
  if (METAPI_INTERNAL_HEADER_BLOCKLIST.has(key)) return true;
  if (key.startsWith('x-metapi-')) return true;
  return !allowed.has(key);
}

function extractSafePassthroughHeaders(
  headers?: Record<string, unknown>,
  allowed = GENERIC_PASSTHROUGH_ALLOWED_HEADERS,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (!key || shouldSkipPassthroughHeader(key, allowed)) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractClaudePassthroughHeaders(
  headers?: Record<string, unknown>,
  mode: 'messages' | 'converted' | 'original' = 'messages',
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  const userAgent = getInputHeader(headers, 'user-agent');
  if (mode === 'original' || userAgent?.toLowerCase().startsWith('claude-cli/')) {
    if (userAgent) forwarded['user-agent'] = userAgent;
    const app = getInputHeader(headers, 'x-app');
    if (app) forwarded['x-app'] = app;
  }
  if (mode === 'converted') return forwarded;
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

function extractOpenAiPassthroughHeaders(
  headers?: Record<string, unknown>,
  protocol: 'responses' | 'chat' = 'responses',
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = key.startsWith('x-stainless-') || (protocol === 'responses' && (
      key.startsWith('openai-')
      || key.startsWith('x-openai-')
      || key.startsWith('chatgpt-')
      || key === 'originator'
    ));
    if (!shouldForward || isPrivateProtocolHeader(key)) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

function extractCodexPassthroughHeaders(
  headers?: Record<string, unknown>,
  includeExclusions = false,
): Record<string, string> {
  if (!headers) return {};

  const forwarded: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    const shouldForward = (
      key === 'version'
      || key === 'x-responsesapi-include-timing-metrics'
      || (includeExclusions && (key === 'x-codex-exclude' || key === 'x-codex-exclude-stream-fields'))
    );
    if (!shouldForward) continue;

    const value = headerValueToString(rawValue);
    if (!value) continue;
    forwarded[key] = value;
  }

  return forwarded;
}

// 复用常规流程的客户端标识提取规则，不引入提供方生成的默认身份。
export function buildOriginalRequestHeaders(
  source: Record<string, unknown>,
  protocol: ProxyProtocol | 'antigravity',
  tokenValue: string,
  codexAccountId?: string,
): Record<string, string> {
  const safe = withoutConnectionHeaders(source);
  const result = extractSafePassthroughHeaders(
    safe,
    protocol === 'chat' || protocol === 'responses' ? GENERIC_PASSTHROUGH_ALLOWED_HEADERS : COMMON_CLIENT_HEADERS,
  );
  result['content-type'] = 'application/json';
  const encoding = getInputHeader(safe, 'accept-encoding');
  if (encoding && encoding.split(',').every(item => {
    const coding = item.split(';', 1)[0].trim().toLowerCase();
    return coding === 'identity' || getContentDecoder(coding);
  })) result['accept-encoding'] = encoding;
  const mode = getInputHeader(safe, 'sec-fetch-mode');
  if (mode) result['sec-fetch-mode'] = mode;
  if (protocol === 'messages') {
    Object.assign(result, extractClaudePassthroughHeaders(safe, 'original'));
    // Claude Code 使用 x-api-key，新版 SDK 使用 Bearer。只沿用协议形式，凭据来自站点。
    const bearer = result['anthropic-version'] && !getInputHeader(safe, 'x-api-key')
      && /^Bearer\s+\S/i.test(getInputHeader(safe, 'authorization') ?? '');
    result['anthropic-version'] ??= '2023-06-01';
    if (bearer) result.authorization = `Bearer ${tokenValue}`;
    else result['x-api-key'] = tokenValue;
  } else if (protocol === 'gemini' || protocol === 'antigravity') {
    if (protocol === 'antigravity') result.authorization = `Bearer ${tokenValue}`;
    else result['x-goog-api-key'] = tokenValue;
    const client = getInputHeader(safe, 'x-goog-api-client');
    if (client) result['x-goog-api-client'] = client;
  } else {
    if (protocol === 'chat' || protocol === 'responses') Object.assign(result, extractOpenAiPassthroughHeaders(safe, protocol));
    if (protocol === 'responses') {
      Object.assign(
        result,
        extractCodexResponsesIdentity(safe),
        extractCodexPassthroughHeaders(safe, true),
      );
      if (codexAccountId) {
        // 路由信息只随同一账号发送，账号和凭据始终由已选通道提供。
        result['chatgpt-account-id'] = codexAccountId;
        for (const key of ['x-codex-installation-id', 'x-codex-routing-hint']) {
          const value = getInputHeader(safe, key);
          if (value) result[key] = value;
        }
        if (config.codexHeaderDefaults.userAgent) result['user-agent'] = config.codexHeaderDefaults.userAgent;
      }
    }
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
  // Responses 默认请求 reasoning.encrypted_content，Chat 不接受 include。
  delete next.include;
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

export function hasAssistantToolCallHistory(body: Record<string, unknown>): boolean {
  const messages = Array.isArray(body.messages) ? body.messages : [];
  return messages.some((message) => (
    isNonNullObject(message)
    && asTrimmedString(message.role).toLowerCase() === 'assistant'
    && Array.isArray(message.tool_calls)
    && message.tool_calls.length > 0
  ));
}

export function resolveUpstreamEndpointPath(endpoint: UpstreamEndpoint, platform?: string, siteUrl?: string) {
  const sitePlatform = normalizePlatformAlias(platform);
  if (sitePlatform === 'gemini') {
    const prefix = /\/openai(?:\/|$)/i.test(siteUrl?.trim() ?? '') ? '' : '/v1beta/openai';
    return prefix + (endpoint === 'responses' ? '/responses' : '/chat/completions');
  }
  if (sitePlatform === 'codex') return '/responses';
  if (sitePlatform === 'claude' || endpoint === 'messages') return '/v1/messages';
  return endpoint === 'responses' ? '/v1/responses' : '/v1/chat/completions';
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
  downstreamFormat: DownstreamFormat | 'responses' | 'gemini';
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
    return stream
      ? `/v1beta/models/${encodedModel}:streamGenerateContent?alt=sse`
      : `/v1beta/models/${encodedModel}:generateContent`;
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
    const nativeHeaders = Object.fromEntries(Object.entries(commonHeaders).filter(([key]) => !isCredentialHeader(key)));
    nativeHeaders['x-goog-api-key'] = input.tokenValue;
    return {
      path: resolveGeminiNativeEndpointPath(input.stream),
      headers: ensureStreamAcceptHeader(nativeHeaders, input.stream),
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
    const claudeHeaders = extractClaudePassthroughHeaders(
      downstreamHeaders,
      input.downstreamFormat === 'claude' ? 'messages' : 'converted',
    );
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
      path: resolveUpstreamEndpointPath('messages', sitePlatform, input.siteUrl),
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
      ? extractOpenAiPassthroughHeaders(downstreamHeaders)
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
    const configuredResponsesBody = applyConfiguredPayloadRules(body);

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
        body: normalizeCodexResponsesBodyForProxy(configuredResponsesBody, sitePlatform),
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
      path: resolveUpstreamEndpointPath('responses', sitePlatform, input.siteUrl),
      headers,
      body: applyResponsesStorePolicy(configuredResponsesBody, sitePlatform),
      runtime,
    };
  }

  const headers = ensureStreamAcceptHeader(commonHeaders, input.stream);
  const chatBody: Record<string, unknown> = {
    ...openaiBody,
    model: input.modelName,
    stream: input.stream,
  };
  // 其他协议的流默认携带用量，Chat 需要显式请求。保留客户端选项，让站点规则最后生效。
  const options = chatBody.stream_options;
  if (input.stream && input.downstreamFormat !== 'openai' && (options === undefined || isRecord(options))) {
    chatBody.stream_options = { include_usage: true, ...options };
  }
  const configuredChatBody = applyConfiguredPayloadRules(
    input.downstreamFormat === 'responses'
      ? sanitizeResponsesFallbackChatBody(chatBody)
      : chatBody,
  );
  return {
    path: resolveUpstreamEndpointPath('chat', sitePlatform, input.siteUrl),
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
