import { asTrimmedString, isRecord, parseJsonOrValue, parseJsonSafe, cloneJsonValue } from '../../../shared/values.js';
import { buildClaudeMessageId } from '../../shared/streamEvents.js';
import { normalizeUpstreamFinalResponse, toClaudeStopReason, type NormalizedFinalResponse } from '../../shared/normalized.js';
import { cleanAnthropicReasoningSignature } from '../../shared/reasoningTransport.js';
import { toAnthropicUsagePayload } from './usage.js';

type AnthropicRecord = Record<string, unknown>;

export type AnthropicMessagesNormalizedFinalResponse = NormalizedFinalResponse & {
  nativeContent?: AnthropicRecord[];
  stopSequence?: string | null;
  nativeStopReason?: string;
  usagePayload?: AnthropicRecord;
};

function buildAnthropicContent(normalized: NormalizedFinalResponse): Array<Record<string, unknown>> {
  const anthropicNormalized = normalized as AnthropicMessagesNormalizedFinalResponse;
  if (anthropicNormalized.nativeContent?.length) {
    return anthropicNormalized.nativeContent.map((block) => {
      const cloned = cloneJsonValue(block);
      const blockType = asTrimmedString(cloned.type).toLowerCase();
      if (blockType === 'thinking') {
        const signature = cleanAnthropicReasoningSignature(cloned.signature);
        if (signature) cloned.signature = signature;
        else delete cloned.signature;
      }
      return cloned;
    });
  }

  const contentBlocks: Array<Record<string, unknown>> = [];
  const cleanSignature = cleanAnthropicReasoningSignature(normalized.reasoningSignature);
  if (normalized.reasoningContent || cleanSignature) {
    const thinkingBlock: Record<string, unknown> = {
      type: 'thinking',
      thinking: normalized.reasoningContent,
    };
    if (cleanSignature) {
      thinkingBlock.signature = cleanSignature;
    }
    contentBlocks.push(thinkingBlock);
  }
  if (normalized.redactedReasoningContent) {
    contentBlocks.push({
      type: 'redacted_thinking',
      data: normalized.redactedReasoningContent,
    });
  }
  if (normalized.content) {
    contentBlocks.push({
      type: 'text',
      text: normalized.content,
    });
  }
  for (const [index, toolCall] of normalized.toolCalls.entries()) {
    contentBlocks.push({
      type: 'tool_use',
      id: toolCall.id || `toolu_${index}`,
      name: toolCall.name || `tool_${index}`,
      input: parseJsonOrValue(toolCall.arguments),
    });
  }
  return contentBlocks.length > 0
    ? contentBlocks
    : [{ type: 'text', text: '' }];
}

function extractNativeAnthropicContent(payload: unknown): AnthropicRecord[] | undefined {
  if (!isRecord(payload) || !Array.isArray(payload.content)) return undefined;
  const content = payload.content
    .filter((block): block is AnthropicRecord => isRecord(block))
    .map((block) => cloneJsonValue(block));
  return content.length > 0 ? content : undefined;
}

export function toAnthropicCustomToolInput(input: unknown): AnthropicRecord {
  if (isRecord(input)) return cloneJsonValue(input);
  const raw = typeof input === 'string' ? input : JSON.stringify(input) ?? '';
  const parsed = parseJsonSafe(raw);
  return isRecord(parsed) ? parsed : { value: raw };
}

function extractAnthropicContentFromResponsesPayload(payload: unknown): AnthropicRecord[] | undefined {
  if (isRecord(payload) && payload.type === 'response.completed') payload = payload.response;
  if (!isRecord(payload) || !Array.isArray(payload.output)) return undefined;

  const contentBlocks: AnthropicRecord[] = [];

  for (const outputItem of payload.output) {
    if (!isRecord(outputItem)) continue;
    const itemType = asTrimmedString(outputItem.type).toLowerCase();

    if (itemType === 'reasoning') {
      const summary = Array.isArray(outputItem.summary) ? outputItem.summary : [];
      const thinking = summary
        .filter((part): part is AnthropicRecord => isRecord(part))
        .map((part) => asTrimmedString(part.text))
        .filter((text) => text.length > 0)
        .join('');
      const block: AnthropicRecord = {
        type: 'thinking',
        thinking,
      };
      const signature = cleanAnthropicReasoningSignature(outputItem.encrypted_content);
      if (signature) {
        block.signature = signature;
      }
      contentBlocks.push(block);
      continue;
    }

    if (itemType === 'message') {
      const parts = Array.isArray(outputItem.content) ? outputItem.content : [];
      for (const part of parts) {
        if (!isRecord(part)) continue;
        const partType = asTrimmedString(part.type).toLowerCase();
        if ((partType === 'output_text' || partType === 'text') && typeof part.text === 'string') {
          contentBlocks.push({
            type: 'text',
            text: part.text,
          });
        }
      }
      continue;
    }

    if (itemType === 'function_call' || itemType === 'custom_tool_call') {
      const input = itemType === 'custom_tool_call' ? outputItem.input : outputItem.arguments;
      const toolUseId = asTrimmedString(outputItem.call_id) || asTrimmedString(outputItem.id) || `toolu_${contentBlocks.length}`;
      contentBlocks.push({
        type: 'tool_use',
        id: toolUseId,
        name: asTrimmedString(outputItem.name) || 'tool',
        input: itemType === 'custom_tool_call'
          ? toAnthropicCustomToolInput(input)
          : isRecord(input) ? cloneJsonValue(input) : parseJsonOrValue(typeof input === 'string' ? input : ''),
      });
      continue;
    }

    if (itemType === 'web_search_call') {
      const sourceId = asTrimmedString(outputItem.id) || `${contentBlocks.length}`;
      const toolUseId = `srvtoolu_${sourceId}`;
      const action = isRecord(outputItem.action) ? outputItem.action : null;
      const query = asTrimmedString(action?.query);

      contentBlocks.push({
        type: 'server_tool_use',
        id: toolUseId,
        name: 'web_search',
        input: {
          query,
        },
      });
      contentBlocks.push({
        type: 'web_search_tool_result',
        tool_use_id: toolUseId,
        content: [],
      });
    }
  }

  return contentBlocks.length > 0 ? contentBlocks : undefined;
}

function extractStopSequence(payload: unknown): string | null {
  if (!isRecord(payload) || typeof payload.stop_sequence !== 'string') return null;
  return payload.stop_sequence;
}

function extractUsagePayload(payload: unknown): AnthropicRecord | undefined {
  if (!isRecord(payload) || !isRecord(payload.usage)) return undefined;
  return cloneJsonValue(payload.usage);
}

function mergeUsagePayload(
  usage: unknown,
  normalized: AnthropicMessagesNormalizedFinalResponse,
): AnthropicRecord {
  const merged = toAnthropicUsagePayload(usage ?? normalized.usagePayload);
  const usagePayload = normalized.usagePayload;
  if (!usagePayload) return merged;

  for (const [key, value] of Object.entries(usagePayload)) {
    if (key === 'input_tokens' || key === 'output_tokens') continue;
    if (key === 'cache_creation' && isRecord(value) && isRecord(merged.cache_creation)) {
      merged.cache_creation = {
        ...cloneJsonValue(value),
        ...merged.cache_creation,
      };
      continue;
    }
    if (merged[key] === undefined) {
      merged[key] = cloneJsonValue(value);
    }
  }

  return merged;
}

export function normalizeAnthropicMessagesFinalToNormalized(
  payload: unknown,
  modelName: string,
  fallbackText = '',
): AnthropicMessagesNormalizedFinalResponse {
  const nativeContent = extractNativeAnthropicContent(payload) ?? extractAnthropicContentFromResponsesPayload(payload);
  const stopSequence = extractStopSequence(payload);
  const stopReason = isRecord(payload) && payload.type === 'message' ? asTrimmedString(payload.stop_reason) : '';
  const nativeStopReason = ['end_turn', 'stop_sequence', 'pause_turn', 'refusal', 'max_tokens', 'tool_use'].includes(stopReason)
    ? stopReason : undefined;
  const usagePayload = extractUsagePayload(payload);

  return {
    ...normalizeUpstreamFinalResponse(payload, modelName, fallbackText),
    ...(nativeContent ? { nativeContent } : {}),
    ...(nativeStopReason ? { nativeStopReason } : {}),
    ...(stopSequence !== null ? { stopSequence } : {}),
    ...(usagePayload ? { usagePayload } : {}),
  };
}

export function buildNormalizedFinalToAnthropicMessagesBody(
  normalized: NormalizedFinalResponse,
  usage?: unknown,
) {
  const anthropicNormalized = normalized as AnthropicMessagesNormalizedFinalResponse;
  return {
    id: buildClaudeMessageId(normalized.id),
    type: 'message',
    role: 'assistant',
    model: normalized.model,
    content: buildAnthropicContent(normalized),
    stop_reason: anthropicNormalized.nativeStopReason ?? toClaudeStopReason(normalized.finishReason),
    stop_sequence: anthropicNormalized.stopSequence ?? null,
    usage: mergeUsagePayload(usage, anthropicNormalized),
  };
}

export const anthropicMessagesResponseBridge = {
  normalizeFinal: normalizeAnthropicMessagesFinalToNormalized,
  serializeFinal: buildNormalizedFinalToAnthropicMessagesBody,
};
