import { isRecord, cloneJsonValue } from '../../../shared/values.js';
import { invalidRequest } from '../../canonical/envelope.js';
import { readGeminiFormat, withinSchemaBudget } from '../../canonical/outputFormat.js';
import { geminiThinkingConfigToReasoning, resolveGeminiThinkingConfigFromRequest } from './convert.js';

type GeminiRecord = Record<string, unknown>;
type Target = 'gemini' | 'compatible';

const REQUEST_FIELDS = [
  'model', 'systemInstruction', 'cachedContent', 'safetySettings', 'toolConfig', 'labels',
  'serviceTier', 'store', 'continuationToken', 'cacheControl', 'generationConfig', 'tools', 'contents',
];
// 原生请求中，未命中原有字段的配置和工具对象一直整项保留。扩充名单不能缩小这个范围。
const BASE_GENERATION_FIELDS = [
  'stopSequences', 'responseModalities', 'responseMimeType', 'responseSchema',
  'candidateCount', 'maxOutputTokens', 'temperature', 'topP', 'topK', 'presencePenalty',
  'frequencyPenalty', 'seed', 'responseLogprobs', 'logprobs', 'thinkingConfig', 'imageConfig',
];
const GENERATION_FIELDS = [
  ...BASE_GENERATION_FIELDS, 'responseJsonSchema',
  'enableEnhancedCivicAnswers', 'speechConfig', 'mediaResolution', 'enableAffectiveDialog',
  'responseFormat', 'translationConfig', 'audioTranscriptionConfig',
];
const BASE_TOOL_FIELDS = ['functionDeclarations', 'googleSearch', 'urlContext', 'codeExecution'];
const TOOL_FIELDS = [
  ...BASE_TOOL_FIELDS, 'googleSearchRetrieval', 'computerUse', 'fileSearch', 'mcpServers', 'googleMaps',
];
const THINKING_FIELDS = ['thinkingLevel', 'thinkingBudget', 'includeThoughts'];

function snakeName(key: string): string {
  return key.replace(/[A-Z]/g, (letter) => '_' + letter.toLowerCase());
}

function fieldName(record: GeminiRecord, key: string): string {
  if (record[key] !== undefined) return key;
  const alias = snakeName(key);
  return record[alias] !== undefined ? alias : key;
}

// 只在明确的协议层级识别别名。原生请求保留输入写法，兼容转换和元数据用小驼峰。
function selectFields(value: GeminiRecord, keys: string[], target: Target, keepOthers = false): GeminiRecord {
  const next: GeminiRecord = keepOthers ? { ...value } : {};
  for (const key of keys) {
    const alias = snakeName(key);
    const source = value[key] === undefined ? alias : key;
    if (value[source] === undefined) continue;
    if (keepOthers) delete next[alias];
    next[target === 'gemini' ? source : key] = value[source];
  }
  return next;
}

function selectNestedFields(value: GeminiRecord, keys: string[], base: string[], target: Target): GeminiRecord {
  const keepOthers = target === 'gemini' && !base.some((key) => value[key] !== undefined);
  return selectFields(value, keys, target, keepOthers);
}

function selectTools(tools: unknown[], target: Target): GeminiRecord[] {
  return tools.filter(isRecord).map((tool) => {
    const next = selectNestedFields(tool, TOOL_FIELDS, BASE_TOOL_FIELDS, target);
    const key = fieldName(next, 'functionDeclarations');
    const declarations = next[key];
    if (Array.isArray(declarations)) {
      next[key] = declarations.map((item) => isRecord(item)
        ? selectFields(item, ['parametersJsonSchema', 'responseJsonSchema'], target, true)
        : item);
    }
    return next;
  }).filter((item) => target === 'gemini' || Object.keys(item).length > 0);
}

function selectMediaFields(part: GeminiRecord, target: Target) {
  for (const name of ['inlineData', 'fileData']) {
    const key = fieldName(part, name);
    const file = part[key];
    if (isRecord(file)) part[key] = selectFields(file, ['mimeType', 'fileUri', 'displayName'], target, true);
  }
}

function selectContent(content: unknown, target: Target): unknown {
  if (!isRecord(content) || !Array.isArray(content.parts)) return content;
  const parts = content.parts.map((part) => {
    if (!isRecord(part) || (typeof part.text === 'string' && Object.keys(part).length === 1)) return part;
    const next = selectFields(part, [
      'functionCall', 'functionResponse', 'inlineData', 'fileData', 'thoughtSignature',
      'executableCode', 'codeExecutionResult', 'videoMetadata', 'mediaResolution',
    ], target, true);
    selectMediaFields(next, target);
    if (target === 'compatible' && isRecord(next.functionResponse) && Array.isArray(next.functionResponse.parts)) {
      next.functionResponse = {
        ...next.functionResponse,
        parts: next.functionResponse.parts.map((entry) => {
          if (!isRecord(entry)) return entry;
          const media = selectFields(entry, ['inlineData', 'fileData'], target, true);
          selectMediaFields(media, target);
          return media;
        }),
      };
    }
    return next;
  });
  return { ...content, parts };
}

type GeminiGenerateContentRequest = GeminiRecord;

export function selectGeminiRequestFields(body: GeminiRecord, target: Target, includeContents = true): GeminiRecord {
  const next = selectFields(body, REQUEST_FIELDS, target);
  if (includeContents && Array.isArray(next.contents)) {
    next.contents = next.contents.filter(isRecord).map((content) => selectContent(content, target));
  }
  const systemKey = fieldName(next, 'systemInstruction');
  if (next[systemKey] !== undefined) next[systemKey] = selectContent(next[systemKey], target);
  if (Array.isArray(next.tools)) next.tools = selectTools(next.tools, target);
  const toolKey = fieldName(next, 'toolConfig');
  const tool = next[toolKey];
  if (isRecord(tool)) {
    const config = selectFields(tool, ['functionCallingConfig', 'retrievalConfig'], target, true);
    const key = fieldName(config, 'functionCallingConfig');
    const calling = config[key];
    if (isRecord(calling)) config[key] = selectFields(calling, ['allowedFunctionNames'], target, true);
    next[toolKey] = config;
  }
  const generationKey = fieldName(next, 'generationConfig');
  const generation = next[generationKey];
  if (isRecord(generation)) {
    const config = selectNestedFields(generation, GENERATION_FIELDS, BASE_GENERATION_FIELDS, target);
    const key = fieldName(config, 'thinkingConfig');
    const thinking = config[key];
    if (isRecord(thinking)) config[key] = selectFields(thinking, THINKING_FIELDS, target, true);
    next[generationKey] = config;
  }
  return next;
}

function normalizeRequest(
  body: unknown,
  modelName = '',
  target: Target = 'gemini',
): GeminiGenerateContentRequest {
  if (!isRecord(body)) return {};
  const next = selectGeminiRequestFields(body, target);
  const generationKey = fieldName(next, 'generationConfig');
  const generation = next[generationKey];
  const config = isRecord(generation) ? generation : {};
  const thinkingKey = fieldName(config, 'thinkingConfig');
  const explicit = config[thinkingKey];
  const thinking = isRecord(explicit) ? explicit : {};
  const canonical = target === 'gemini' ? selectFields(thinking, THINKING_FIELDS, 'compatible') : thinking;
  const hasExplicitThinking = target === 'gemini'
    ? canonical.thinkingLevel !== undefined || canonical.thinkingBudget !== undefined
    : geminiThinkingConfigToReasoning(canonical) !== null;
  if (!hasExplicitThinking) {
    const derived = resolveGeminiThinkingConfigFromRequest(
      modelName || (typeof body.model === 'string' ? body.model : ''),
      body,
    );
    if (derived) {
      if (canonical.includeThoughts !== undefined) delete derived.includeThoughts;
      config[thinkingKey] = { ...thinking, ...derived };
      next[generationKey] = config;
    }
  }
  return cloneJsonValue(next);
}

function countTokensModelName(requested: unknown, actualModel: string): string {
  const model = actualModel.replace(/^models\//, '');
  return typeof requested === 'string' && requested && !requested.startsWith('models/') ? model : `models/${model}`;
}

function normalizeCountTokensRequest(body: unknown, actualModel: string, internalUpstream: boolean): GeminiRecord {
  if (!isRecord(body)) return {};
  const key = fieldName(body, 'generateContentRequest');
  const value = body[key];
  const nested = isRecord(value) ? value : null;
  // 两种输入互斥，指定完整生成请求时忽略外层 contents。模型始终取自已授权的路由。
  const request = normalizeRequest(nested ?? body, actualModel);
  if (internalUpstream || nested || request.model !== undefined) {
    request.model = countTokensModelName(request.model, actualModel);
  }
  return nested && !internalUpstream ? { [key]: request } : request;
}

function validateOutputFormat(body: unknown, native: boolean) {
  if (!isRecord(body)) return;
  const generation = body[fieldName(body, 'generationConfig')];
  if (!isRecord(generation)) return;
  const config = selectFields(generation, GENERATION_FIELDS, 'compatible');
  if (config.responseSchema !== undefined && !isRecord(config.responseSchema)) {
    return invalidRequest('generationConfig.responseSchema must be an object');
  }
  // 原生端点能直接接收非 JSON 的输出类型，兼容端点没有等价映射。
  if (native && config.responseJsonSchema === undefined) {
    if (!withinSchemaBudget(config.responseSchema)) return invalidRequest('Invalid generationConfig.responseSchema');
    return;
  }
  if (readGeminiFormat(config) === null) {
    return invalidRequest('Invalid or unsupported generationConfig response format');
  }
}

export const geminiGenerateContentInbound = { validateOutputFormat, normalizeRequest, normalizeCountTokensRequest, countTokensModelName, fieldName, snakeName };
