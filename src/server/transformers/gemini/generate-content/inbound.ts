import { isRecord, cloneJsonValue } from '../../../shared/values.js';
import { geminiThinkingConfigToReasoning, resolveGeminiThinkingConfigFromRequest } from './convert.js';

type GeminiRecord = Record<string, unknown>;

// GenerateContentRequest、GenerationConfig 和 Tool 的公开字段。请求和元数据共用同一份名单。
const REQUEST_FIELDS = [
  'model', 'systemInstruction', 'cachedContent', 'safetySettings', 'toolConfig', 'labels',
  'serviceTier', 'store', 'continuationToken', 'cacheControl',
];
export const GEMINI_GENERATION_CONFIG_FIELDS = [
  'stopSequences', 'responseModalities', 'responseMimeType', 'responseSchema', 'responseJsonSchema',
  'candidateCount', 'maxOutputTokens', 'temperature', 'topP', 'topK', 'presencePenalty',
  'frequencyPenalty', 'seed', 'responseLogprobs', 'logprobs', 'thinkingConfig', 'imageConfig',
  'enableEnhancedCivicAnswers', 'speechConfig', 'mediaResolution', 'enableAffectiveDialog',
  'responseFormat', 'translationConfig', 'audioTranscriptionConfig',
];
const TOOL_FIELDS = [
  'functionDeclarations', 'googleSearch', 'urlContext', 'codeExecution', 'googleSearchRetrieval',
  'computerUse', 'fileSearch', 'mcpServers', 'googleMaps',
];

function cloneFields(value: GeminiRecord, keys: readonly string[]): GeminiRecord {
  const next: GeminiRecord = {};
  for (const key of keys) {
    if (value[key] !== undefined) next[key] = cloneJsonValue(value[key]);
  }
  return next;
}

export function cloneGeminiTools(value: unknown[]): GeminiRecord[] {
  return value.filter(isRecord)
    .map((item) => cloneFields(item, TOOL_FIELDS))
    .filter((item) => Object.keys(item).length > 0);
}

export type GeminiGenerateContentRequest = GeminiRecord;

function normalizeRequest(
  body: unknown,
  modelName = '',
  target: 'gemini' | 'compatible' = 'gemini',
): GeminiGenerateContentRequest {
  if (!isRecord(body)) return {};

  const next = cloneFields(body, REQUEST_FIELDS);
  if (body.contents !== undefined) {
    next.contents = cloneJsonValue(Array.isArray(body.contents) ? body.contents.filter(isRecord) : body.contents);
  }
  if (body.tools !== undefined) {
    next.tools = Array.isArray(body.tools) ? cloneGeminiTools(body.tools) : cloneJsonValue(body.tools);
  }
  if (body.generationConfig !== undefined) {
    next.generationConfig = isRecord(body.generationConfig)
      ? cloneFields(body.generationConfig, GEMINI_GENERATION_CONFIG_FIELDS)
      : cloneJsonValue(body.generationConfig);
  }

  const generationConfig = isRecord(next.generationConfig) ? next.generationConfig : {};
  const thinking = isRecord(generationConfig.thinkingConfig) ? generationConfig.thinkingConfig : {};
  // 原生等级和预算由上游解释。跨协议没有对应值时，仍可使用客户端提供的兼容参数。
  const hasExplicitThinking = target === 'gemini'
    ? thinking.thinkingLevel !== undefined || thinking.thinkingBudget !== undefined
    : geminiThinkingConfigToReasoning(thinking) !== null;
  if (!hasExplicitThinking) {
    const derived = resolveGeminiThinkingConfigFromRequest(
      modelName || (typeof body.model === 'string' ? body.model : ''),
      body,
    );
    if (derived) {
      generationConfig.thinkingConfig = target === 'gemini'
        ? { ...derived, ...thinking }
        : { ...thinking, ...derived };
      next.generationConfig = generationConfig;
    }
  }
  return next;
}

function normalizeCountTokensRequest(body: unknown, actualModel: string, internalUpstream: boolean): GeminiRecord {
  const nested = isRecord(body) && isRecord(body.generateContentRequest) ? body.generateContentRequest : null;
  // 两种输入互斥，指定完整生成请求时忽略外层 contents。模型始终取自已授权的路由。
  const request = normalizeRequest(nested ?? body, actualModel);
  if (nested || request.model !== undefined) {
    const model = actualModel.replace(/^models\//, '');
    request.model = typeof request.model === 'string' && request.model && !request.model.startsWith('models/')
      ? model
      : `models/${model}`;
  }
  return nested && !internalUpstream ? { generateContentRequest: request } : request;
}

export const geminiGenerateContentInbound = { normalizeRequest, normalizeCountTokensRequest };
