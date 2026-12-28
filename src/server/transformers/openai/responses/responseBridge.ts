import { ensureResponseId } from './responseId.js';
import { openAiUsageDetails } from '../usage.js';
import { asTrimmedString, isNonNullObject, cloneJsonValue } from '../../../shared/values.js';
import {
  normalizeStopReason,
  normalizeUpstreamFinalResponse,
  orderedContentBlocks,
  stringifyToolInput,
  type NormalizedFinalResponse,
} from '../../shared/normalized.js';
import { decodeOpenAiEncryptedReasoning } from '../../shared/reasoningTransport.js';
import { decodeResponsesMcpCompatToolCall } from './mcpCompatibility.js';

let syntheticIdCounter = 0;

function createSyntheticId(prefix: 'resp' | 'msg' | 'call'): string {
  syntheticIdCounter += 1;
  return `${prefix}_${Date.now()}_${syntheticIdCounter}`;
}

function toFunctionCallItemId(callId: string): string {
  const trimmed = callId.trim();
  if (!trimmed) {
    const syntheticCallId = createSyntheticId('call');
    return `fc_${syntheticCallId.slice('call_'.length)}`;
  }
  return trimmed.startsWith('call_') ? `fc_${trimmed.slice('call_'.length)}` : `fc_${trimmed}`;
}

function ensureMessageId(rawId: string): string {
  const trimmed = rawId.trim() || createSyntheticId('msg');
  return trimmed.startsWith('msg_') ? trimmed : `msg_${trimmed}`;
}

function ensureFunctionCallId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!trimmed) return createSyntheticId('call');
  return trimmed.startsWith('call_') ? trimmed : `call_${trimmed}`;
}

export type ResponsesUsageSummary = {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  upstreamUsagePresent?: boolean;
  inputTokensDetails?: Record<string, unknown>;
  outputTokensDetails?: Record<string, unknown>;
};

export type ResponsesToolCall = {
  id: string;
  name: string;
  arguments: string;
};

export type ResponsesFinalSerializationMode = 'response' | 'compact';

type ResponsesOutputItem = Record<string, unknown>;

function extractToolCallsFromUpstream(payload: unknown): ResponsesToolCall[] {
  if (!isNonNullObject(payload)) return [];

  if (Array.isArray(payload.choices)) {
    const choice = payload.choices[0];
    const message = isNonNullObject((choice as any)?.message) ? (choice as any).message : {};
    const toolCalls = Array.isArray((message as any).tool_calls) ? (message as any).tool_calls : [];
    return toolCalls
      .map((item: unknown, index: number) => {
        if (!isNonNullObject(item)) return null;
        const fn = isNonNullObject(item.function) ? item.function : {};
        const id = typeof item.id === 'string' && item.id.trim().length > 0
          ? item.id
          : `call_${index}`;
        const name = typeof fn.name === 'string' ? fn.name : '';
        const args = stringifyToolInput(fn.arguments) ?? '';
        return {
          id: ensureFunctionCallId(id),
          name,
          arguments: args,
        };
      })
      .filter((item): item is ResponsesToolCall => !!item);
  }

  return [];
}

function extractToolCallsFromNormalized(normalized: NormalizedFinalResponse): ResponsesToolCall[] {
  return normalized.toolCalls
    .map((item) => {
      const id = ensureFunctionCallId(item.id);
      const name = item.name.trim();
      if (!name) return null;
      return { id, name, arguments: item.arguments };
    })
    .filter((item): item is ResponsesToolCall => !!item);
}

function extractAnnotationsFromUpstream(payload: unknown): unknown[] {
  if (!isNonNullObject(payload)) return [];

  if (Array.isArray(payload.choices)) {
    const choice = payload.choices[0];
    const message = isNonNullObject((choice as any)?.message) ? (choice as any).message : {};
    const annotations = Array.isArray((message as any).annotations) ? (message as any).annotations : [];
    return annotations.map((item) => cloneJsonValue(item));
  }

  if (payload.type === 'message' && Array.isArray(payload.content)) {
    const annotations = payload.content
      .filter((item): item is Record<string, unknown> => isNonNullObject(item))
      .flatMap((item) => (Array.isArray(item.annotations) ? item.annotations : []));
    return annotations.map((item) => cloneJsonValue(item));
  }

  return [];
}

function extractSyntheticOutputItemsFromUpstream(payload: unknown): ResponsesOutputItem[] {
  if (!isNonNullObject(payload) || !Array.isArray(payload.output)) return [];

  return payload.output
    .map((rawItem): ResponsesOutputItem | null => {
      if (!isNonNullObject(rawItem)) return null;
      const itemType = asTrimmedString(rawItem.type).toLowerCase();
      if (!itemType) return null;

      if (itemType === 'message') {
        return {
          id: asTrimmedString(rawItem.id) || ensureMessageId(''),
          type: 'message',
          role: asTrimmedString(rawItem.role) || 'assistant',
          status: asTrimmedString(rawItem.status) || 'completed',
          content: Array.isArray(rawItem.content) ? cloneJsonValue(rawItem.content) : [],
        };
      }

      if (itemType === 'reasoning') {
        return {
          id: asTrimmedString(rawItem.id) || ensureMessageId(''),
          type: 'reasoning',
          status: asTrimmedString(rawItem.status) || 'completed',
          encrypted_content: rawItem.encrypted_content,
          summary: Array.isArray(rawItem.summary) ? cloneJsonValue(rawItem.summary) : [],
        };
      }

      if (itemType === 'function_call') {
        return {
          id: asTrimmedString(rawItem.id) || ensureFunctionCallId(''),
          type: 'function_call',
          status: asTrimmedString(rawItem.status) || 'completed',
          call_id: asTrimmedString(rawItem.call_id) || ensureFunctionCallId(asTrimmedString(rawItem.id)),
          name: asTrimmedString(rawItem.name),
          arguments: stringifyToolInput(rawItem.arguments) ?? '',
        };
      }

      if (itemType === 'custom_tool_call') {
        return {
          id: asTrimmedString(rawItem.id) || ensureFunctionCallId(''),
          type: 'custom_tool_call',
          status: asTrimmedString(rawItem.status) || 'completed',
          call_id: asTrimmedString(rawItem.call_id) || ensureFunctionCallId(asTrimmedString(rawItem.id)),
          name: asTrimmedString(rawItem.name),
          input: stringifyToolInput(rawItem.input) ?? '',
        };
      }

      if (itemType === 'function_call_output' || itemType === 'custom_tool_call_output') {
        return {
          id: asTrimmedString(rawItem.id) || ensureMessageId(''),
          type: itemType,
          status: asTrimmedString(rawItem.status) || 'completed',
          call_id: asTrimmedString(rawItem.call_id),
          output: cloneJsonValue(rawItem.output),
        };
      }

      if (itemType === 'image_generation_call') {
        return {
          id: asTrimmedString(rawItem.id) || ensureMessageId(''),
          type: 'image_generation_call',
          status: asTrimmedString(rawItem.status) || 'completed',
          result: cloneJsonValue(rawItem.result),
          partial_images: Array.isArray(rawItem.partial_images) ? cloneJsonValue(rawItem.partial_images) : [],
          ...(rawItem.background !== undefined ? { background: cloneJsonValue(rawItem.background) } : {}),
          ...(rawItem.mime_type !== undefined ? { mime_type: cloneJsonValue(rawItem.mime_type) } : {}),
          ...(rawItem.output_format !== undefined ? { output_format: cloneJsonValue(rawItem.output_format) } : {}),
          ...(rawItem.quality !== undefined ? { quality: cloneJsonValue(rawItem.quality) } : {}),
          ...(rawItem.size !== undefined ? { size: cloneJsonValue(rawItem.size) } : {}),
          ...(rawItem.revised_prompt !== undefined ? { revised_prompt: cloneJsonValue(rawItem.revised_prompt) } : {}),
        };
      }

      if (itemType.startsWith('mcp_')) {
        return cloneJsonValue(rawItem);
      }

      return null;
    })
    .filter((item): item is ResponsesOutputItem => item !== null);
}

function collectOutputTextFromItems(items: ResponsesOutputItem[]): string {
  const textParts: string[] = [];

  for (const item of items) {
    if (asTrimmedString(item.type).toLowerCase() !== 'message') continue;
    const content = Array.isArray(item.content) ? item.content : [];
    for (const part of content) {
      if (!isNonNullObject(part)) continue;
      const partType = asTrimmedString(part.type).toLowerCase();
      if ((partType === 'output_text' || partType === 'text') && typeof part.text === 'string') {
        textParts.push(part.text);
      }
    }
  }

  return textParts.join('');
}

function extractSyntheticUsageDetails(upstreamPayload: unknown): {
  inputTokensDetails?: Record<string, unknown>;
  outputTokensDetails?: Record<string, unknown>;
} {
  if (!isNonNullObject(upstreamPayload) || !isNonNullObject(upstreamPayload.usage)) {
    return {};
  }

  const usage = upstreamPayload.usage;
  const promptDetails = (
    (isNonNullObject(usage.input_tokens_details) ? usage.input_tokens_details : null)
    ?? (isNonNullObject(usage.prompt_tokens_details) ? usage.prompt_tokens_details : null)
  );
  const completionDetails = (
    (isNonNullObject(usage.output_tokens_details) ? usage.output_tokens_details : null)
    ?? (isNonNullObject(usage.completion_tokens_details) ? usage.completion_tokens_details : null)
  );

  return {
    ...(promptDetails ? { inputTokensDetails: cloneJsonValue(promptDetails) } : {}),
    ...(completionDetails ? { outputTokensDetails: cloneJsonValue(completionDetails) } : {}),
  };
}

export function normalizeOpenAiResponsesFinalToNormalized(
  payload: unknown,
  modelName: string,
  fallbackText = '',
): NormalizedFinalResponse {
  return normalizeUpstreamFinalResponse(payload, modelName, fallbackText);
}

function buildResponsesUsagePayload(
  usage: ResponsesUsageSummary,
  syntheticUsageDetails: {
    inputTokensDetails?: Record<string, unknown>;
    outputTokensDetails?: Record<string, unknown>;
  },
): Record<string, unknown> {
  return {
    input_tokens: usage.promptTokens,
    output_tokens: usage.completionTokens,
    total_tokens: usage.totalTokens,
    ...openAiUsageDetails(usage, 'responses'),
    ...(usage.inputTokensDetails ?? syntheticUsageDetails.inputTokensDetails
      ? { input_tokens_details: cloneJsonValue(usage.inputTokensDetails ?? syntheticUsageDetails.inputTokensDetails) }
      : {}),
    ...(usage.outputTokensDetails ?? syntheticUsageDetails.outputTokensDetails
      ? { output_tokens_details: cloneJsonValue(usage.outputTokensDetails ?? syntheticUsageDetails.outputTokensDetails) }
      : {}),
  };
}

export function buildNormalizedFinalToOpenAiResponsesPayload(input: {
  upstreamPayload: unknown;
  normalized: NormalizedFinalResponse;
  usage: ResponsesUsageSummary;
  serializationMode?: ResponsesFinalSerializationMode;
}): Record<string, unknown> {
  const {
    upstreamPayload,
    normalized,
    usage,
    serializationMode = 'response',
  } = input;
  if (isNonNullObject(upstreamPayload)) {
    if (upstreamPayload.object === 'response.compaction') {
      return upstreamPayload;
    }
    if (serializationMode === 'response' && upstreamPayload.object === 'response') {
      return upstreamPayload;
    }
  }

  // 归一化的工具调用可能优先给出 tool_calls。输出受限仍以源协议的显式原因为准。
  const source = isNonNullObject(upstreamPayload) ? upstreamPayload : {};
  const sourceReason = Array.isArray(source.choices) ? source.choices[0]?.finish_reason
    : Array.isArray(source.candidates) ? source.candidates[0]?.finishReason : source.stop_reason;
  const limited = normalized.finishReason === 'length' || normalizeStopReason(sourceReason) === 'length';
  const filtered = normalized.finishReason === 'content_filter' || normalizeStopReason(sourceReason) === 'content_filter';
  const reason = filtered ? 'content_filter' : limited ? 'max_output_tokens' : undefined;
  const status = reason ? 'incomplete' : 'completed';
  const normalizedId = normalized.id.trim() || createSyntheticId('resp');
  const responseId = ensureResponseId(normalizedId, () => createSyntheticId('resp'));
  const messageId = ensureMessageId(normalizedId);
  const syntheticOutput = extractSyntheticOutputItemsFromUpstream(upstreamPayload);
  const syntheticUsageDetails = extractSyntheticUsageDetails(upstreamPayload);
  const toolCalls = (() => {
    if (normalized.contentBlocks || normalized.refusal) return normalized.toolCalls;
    const extracted = extractToolCallsFromUpstream(upstreamPayload);
    if (extracted.length > 0) return extracted;
    return extractToolCallsFromNormalized(normalized);
  })();
  const rawReasoningSignature = normalized.reasoningSignature?.trim() ?? '';
  const encryptedReasoning = decodeOpenAiEncryptedReasoning(rawReasoningSignature)
    ?? (rawReasoningSignature && !rawReasoningSignature.startsWith('metapi:') ? rawReasoningSignature : null);
  const annotations = extractAnnotationsFromUpstream(upstreamPayload);

  const output: Array<Record<string, unknown>> = syntheticOutput.map((item) => cloneJsonValue(item));
  const hasReasoningItem = output.some((item) => asTrimmedString(item.type).toLowerCase() === 'reasoning');
  const hasMessageItem = output.some((item) => asTrimmedString(item.type).toLowerCase() === 'message');
  const hasToolLikeItem = output.some((item) => {
    const itemType = asTrimmedString(item.type).toLowerCase();
    return (
      itemType === 'function_call'
      || itemType === 'custom_tool_call'
      || itemType === 'function_call_output'
      || itemType === 'custom_tool_call_output'
      || itemType === 'image_generation_call'
    );
  });

  if ((normalized.reasoningContent || encryptedReasoning) && !hasReasoningItem) {
    const reasoningItem: Record<string, unknown> = {
      id: ensureMessageId(`${normalizedId}_reasoning`),
      type: 'reasoning',
      status,
      summary: normalized.reasoningContent
        ? [{
          type: 'summary_text',
          text: normalized.reasoningContent,
        }]
        : [],
    };
    if (encryptedReasoning) {
      reasoningItem.encrypted_content = encryptedReasoning;
    }
    output.push(reasoningItem);
  }

  const blocks = orderedContentBlocks({ ...normalized, toolCalls });
  if (!blocks.length && !output.length) blocks.push({ type: 'text', text: '' });
  let messageCount = 0;
  for (const block of blocks) {
    if (block.type !== 'tool') {
      if (hasMessageItem) continue;
      const textPart: Record<string, unknown> = block.type === 'refusal'
        ? { type: 'refusal', refusal: block.text } : { type: 'output_text', text: block.text };
      if (block.type === 'text' && annotations.length > 0 && !messageCount) textPart.annotations = annotations;
      const previous = output.at(-1);
      if (previous?.type === 'message' && Array.isArray(previous.content)) {
        previous.content.push(textPart);
        continue;
      }
      output.push({
        id: messageCount ? `${messageId}_${messageCount}` : messageId,
        type: 'message',
        role: 'assistant',
        status,
        content: [textPart],
      });
      messageCount++;
      continue;
    }
    if (hasToolLikeItem) continue;
    const toolCall = toolCalls[block.index];
    const mcpItem = decodeResponsesMcpCompatToolCall(toolCall.name, toolCall.arguments);
    output.push(mcpItem ?? {
      id: toFunctionCallItemId(toolCall.id),
      type: 'function_call',
      status,
      call_id: toolCall.id,
      name: toolCall.name,
      arguments: toolCall.arguments,
    });
  }

  const usagePayload = usage.upstreamUsagePresent === false ? null : buildResponsesUsagePayload(usage, syntheticUsageDetails);
  if (serializationMode === 'compact') {
    return {
      id: responseId,
      object: 'response.compaction',
      created_at: normalized.created,
      output,
      usage: usagePayload,
    };
  }

  return {
    id: responseId,
    object: 'response',
    created_at: normalized.created,
    status,
    ...(reason ? { incomplete_details: { reason } } : {}),
    model: normalized.model,
    output,
    output_text: normalized.content || collectOutputTextFromItems(output),
    usage: usagePayload,
  };
}

export const openAiResponsesResponseBridge = {
  normalizeFinal: normalizeOpenAiResponsesFinalToNormalized,
  serializeFinal: buildNormalizedFinalToOpenAiResponsesPayload,
};
