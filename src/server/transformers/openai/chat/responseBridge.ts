import { asRecord, isRecord } from '../../../shared/values.js';
import { openAiUsageDetails } from '../usage.js';
import {
  buildSyntheticOpenAiChunks,
  mergeOpenAiToolCall,
  normalizeUpstreamFinalResponse,
  serializeFinalResponse,
  usageIncludingCache,
  type NormalizedFinalResponse, type UsageCounts,
} from '../../shared/normalized.js';
import { extractChatChoices, extractChatResponseExtras, mergeChatMessageFields } from './helpers.js';
import type { OpenAiChatChoice, OpenAiChatNormalizedFinalResponse } from './model.js';

function mergeUsagePayload(
  usage: unknown,
  normalized: OpenAiChatNormalizedFinalResponse,
): Record<string, unknown> | undefined {
  const merged = { ...asRecord(normalized.chatPayload?.usage), ...asRecord(usage) };
  for (const key of ['prompt_tokens_details', 'completion_tokens_details'] as const) {
    const details = normalized.usageDetails?.[key];
    if (details) merged[key] = { ...asRecord(merged[key]), ...details };
  }
  return Object.keys(merged).length > 0 ? merged : undefined;
}

export function normalizeOpenAiChatFinalToNormalized(
  payload: unknown,
  modelName: string,
  fallbackText = '',
): OpenAiChatNormalizedFinalResponse {
  const choices = extractChatChoices(payload);
  const primaryChoice = choices.at(0);
  return {
    ...normalizeUpstreamFinalResponse(payload, modelName, fallbackText),
    ...(isRecord(payload) && Array.isArray(payload.choices) ? { choices, chatPayload: payload } : {}),
    ...(primaryChoice?.annotations?.length ? { annotations: primaryChoice.annotations } : {}),
    ...(primaryChoice?.citations?.length ? { citations: primaryChoice.citations } : {}),
    ...extractChatResponseExtras(payload),
  };
}

function serializeChatChoice(choice: OpenAiChatChoice, stream: boolean) {
  const message: Record<string, unknown> = {
    role: choice.role || 'assistant',
    content: choice.content,
    ...(choice.refusal && { refusal: choice.refusal }),
  };
  if (choice.reasoningContent) {
    message.reasoning_content = choice.reasoningContent;
  }
  if (Array.isArray(choice.toolCalls) && choice.toolCalls.length > 0) {
    message.tool_calls = choice.toolCalls.map((toolCall, index) => mergeOpenAiToolCall(toolCall.source, {
      ...(stream ? { index: toolCall.index ?? index } : {}),
      id: toolCall.id || `call_${index}`,
      type: 'function',
      function: {
        name: toolCall.name,
        arguments: toolCall.arguments,
      },
    }));
  }
  if (Array.isArray(choice.annotations) && choice.annotations.length > 0) {
    message.annotations = choice.annotations;
  }

  const { delta, message: original, ...fields } = choice.source ?? {};
  return {
    ...fields,
    index: choice.index,
    message: mergeChatMessageFields(original ?? delta, message),
    finish_reason: choice.finishReason || (choice.toolCalls?.length ? 'tool_calls' : 'stop'),
  };
}

function hasUsageCounts(usage: unknown): usage is UsageCounts {
  return isRecord(usage)
    && typeof usage.promptTokens === 'number'
    && typeof usage.completionTokens === 'number'
    && typeof usage.totalTokens === 'number';
}

export function buildNormalizedFinalToOpenAiChatPayload(
  normalized: NormalizedFinalResponse,
  usage?: unknown,
) {
  const chatNormalized = normalized as OpenAiChatNormalizedFinalResponse;
  const normalizedUsage = hasUsageCounts(usage) ? usageIncludingCache(usage) : undefined;
  const payload = serializeFinalResponse(
    'openai',
    normalized,
    normalizedUsage ?? { promptTokens: 0, completionTokens: 0, totalTokens: 0 },
  );

  const choices: OpenAiChatChoice[] = chatNormalized.choices ?? [{
    index: 0,
    content: normalized.content,
    refusal: normalized.refusal,
    reasoningContent: normalized.reasoningContent,
    toolCalls: normalized.toolCalls,
    finishReason: normalized.toolCalls.length > 0 ? 'tool_calls' : normalized.finishReason,
    annotations: chatNormalized.annotations,
    citations: chatNormalized.citations,
  }];

  payload.choices = choices.map((choice) => serializeChatChoice(choice, false))
    .sort((left, right) => left.index - right.index);

  if (Array.isArray(chatNormalized.citations) && chatNormalized.citations.length > 0) {
    payload.citations = chatNormalized.citations;
  }

  if (!normalizedUsage || chatNormalized.chatPayload?.usage === null) {
    // 没有解析后的计数时，沿用上游值或缺省状态，避免默认零值覆盖原始用量。
    delete payload.usage;
  } else {
    payload.usage = mergeUsagePayload({ ...asRecord(payload.usage), ...openAiUsageDetails(usage, 'chat') }, chatNormalized);
  }

  return { ...chatNormalized.chatPayload, ...payload };
}

export function buildNormalizedFinalToOpenAiChatChunks(normalized: NormalizedFinalResponse) {
  const chatNormalized = normalized as OpenAiChatNormalizedFinalResponse;
  if (chatNormalized.choices) {
    // 请求流式响应但上游返回了 Chat 整包。扩展随正文发出，整包用量只放在结束块。
    const { usage, ...source } = chatNormalized.chatPayload ?? {};
    const base = {
      id: normalized.id, object: 'chat.completion.chunk', created: normalized.created, model: normalized.model,
    };
    const choices = chatNormalized.choices.map((choice) => serializeChatChoice(choice, true))
      .sort((left, right) => left.index - right.index);
    if (!choices.length) return [{ ...chatNormalized.chatPayload, ...base, choices: [] }];
    return [
      {
        ...source,
        ...base,
        choices: choices.map(({ message, ...fields }) => ({ ...fields, delta: message, finish_reason: null })),
        ...(chatNormalized.citations?.length ? { citations: chatNormalized.citations } : {}),
      },
      {
        ...base,
        choices: choices.map(({ index, finish_reason }) => ({ index, delta: {}, finish_reason })),
        ...(usage !== undefined ? { usage } : {}),
      },
    ];
  }

  const chunks = buildSyntheticOpenAiChunks(normalized);
  if (Array.isArray(chatNormalized.citations) && chatNormalized.citations.length > 0) {
    chunks[0] = {
      ...chunks[0],
      citations: chatNormalized.citations,
    };
  }

  if (Array.isArray(chatNormalized.annotations) && chatNormalized.annotations.length > 0) {
    const firstChunk = isRecord(chunks[0]) ? chunks[0] : null;
    const firstChoice = firstChunk && Array.isArray(firstChunk.choices) ? firstChunk.choices[0] : null;
    if (isRecord(firstChoice) && isRecord(firstChoice.delta)) {
      firstChoice.delta.annotations = chatNormalized.annotations;
    }
  }

  return chunks;
}

export const openAiChatResponseBridge = {
  normalizeFinal: normalizeOpenAiChatFinalToNormalized,
  serializeFinal: buildNormalizedFinalToOpenAiChatPayload,
  buildSyntheticChunks: buildNormalizedFinalToOpenAiChatChunks,
};
