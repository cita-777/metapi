import { asRecord, isRecord, cloneJsonValue } from '../../../shared/values.js';
import { parseFiniteNumber } from '../../../shared/numbers.js';
import { extractTextAndReasoning } from '../../shared/messageText.js';
import type { NormalizedStreamEvent } from '../../shared/normalized.js';
import type {
  OpenAiChatChoice,
  OpenAiChatChoiceDelta,
  OpenAiChatNormalizedFinalResponse,
  OpenAiChatNormalizedStreamEvent,
  OpenAiChatRequestMetadata,
  OpenAiChatToolCall,
  OpenAiChatUsageDetails,
} from './model.js';
import { fromTransformerMetadataRecord } from '../../shared/normalized.js';

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      if (typeof item === 'string') return item.trim();
      if (isRecord(item)) {
        const direct = typeof item.url === 'string'
          ? item.url
          : typeof item.uri === 'string'
            ? item.uri
            : '';
        return direct.trim();
      }
      return '';
    })
    .filter((item) => item.length > 0);
}

function toNumericRecord(value: unknown): Record<string, number> | undefined {
  if (!isRecord(value)) return undefined;
  const entries = Object.entries(value)
    .map(([key, raw]) => {
      const numeric = parseFiniteNumber(raw);
      if (numeric === undefined) return null;
      return [key, numeric] as const;
    })
    .filter((entry): entry is readonly [string, number] => !!entry);
  if (entries.length <= 0) return undefined;
  return Object.fromEntries(entries);
}

function stableKey(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableKey(item)).join(',')}]`;
  }
  if (isRecord(value)) {
    const entries = Object.entries(value)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, nested]) => `${JSON.stringify(key)}:${stableKey(nested)}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

function annotationUrl(annotation: Record<string, unknown>): string {
  const urlCitation = asRecord(annotation.url_citation) ?? asRecord(annotation.urlCitation);
  const direct = typeof annotation.url === 'string' ? annotation.url : '';
  const nested = urlCitation && typeof urlCitation.url === 'string' ? urlCitation.url : '';
  return (direct || nested).trim();
}

function collectToolCalls(value: unknown): OpenAiChatToolCall[] {
  if (!Array.isArray(value)) return [];
  const toolCalls: OpenAiChatToolCall[] = [];

  for (const item of value) {
    if (!isRecord(item)) continue;
    const functionPart = isRecord(item.function) ? item.function : null;
    if (!functionPart) continue;
    const name = typeof functionPart.name === 'string' ? functionPart.name : '';
    const id = typeof item.id === 'string' ? item.id : '';
    const args = typeof functionPart.arguments === 'string' ? functionPart.arguments : '';
    if (!id && !name && !args) continue;
    toolCalls.push({
      id,
      name,
      arguments: args,
    });
  }

  return toolCalls;
}

function collectToolCallDeltas(value: unknown): OpenAiChatChoiceDelta['toolCallDeltas'] {
  if (!Array.isArray(value)) return undefined;
  const deltas = value
    .map((item, itemIndex) => {
      if (!isRecord(item)) return null;
      const functionPart = isRecord(item.function) ? item.function : {};
      const index = parseFiniteNumber(item.index);
      const delta = {
        index: index !== undefined ? Math.max(0, Math.trunc(index)) : itemIndex,
        id: typeof item.id === 'string' && item.id.trim() ? item.id : undefined,
        name: typeof functionPart.name === 'string' && functionPart.name.trim() ? functionPart.name : undefined,
        argumentsDelta: typeof functionPart.arguments === 'string' ? functionPart.arguments : undefined,
      };
      if (!delta.id && !delta.name && !delta.argumentsDelta) return null;
      return delta;
    })
    .filter((item): item is NonNullable<typeof item> => !!item);

  return deltas.length > 0 ? deltas : undefined;
}

export function dedupeAnnotations(input: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(input)) return [];
  const seen = new Set<string>();
  const result: Array<Record<string, unknown>> = [];

  for (const item of input) {
    if (!isRecord(item)) continue;
    const key = annotationUrl(item) || stableKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(item);
  }

  return result;
}

export function dedupeCitations(input: unknown): string[] {
  const citations = new Set<string>();

  for (const citation of toStringArray(input)) {
    citations.add(citation);
  }

  if (Array.isArray(input)) {
    for (const item of input) {
      if (!isRecord(item)) continue;
      const nestedUrl = annotationUrl(item);
      if (nestedUrl) citations.add(nestedUrl);
    }
  }

  return Array.from(citations);
}

export function extractChoiceAnnotations(choice: unknown): Array<Record<string, unknown>> {
  if (!isRecord(choice)) return [];
  const choiceMessage = asRecord(choice.message);
  const choiceDelta = asRecord(choice.delta);
  return dedupeAnnotations([
    ...(Array.isArray(choice.annotations) ? choice.annotations : []),
    ...(Array.isArray(choiceMessage?.annotations) ? choiceMessage.annotations : []),
    ...(Array.isArray(choiceDelta?.annotations) ? choiceDelta.annotations : []),
  ]);
}

export function extractChoiceCitations(
  choice: unknown,
  sharedCitations: Iterable<string> = [],
): string[] {
  const citations = new Set<string>(sharedCitations);
  for (const annotation of extractChoiceAnnotations(choice)) {
    const url = annotationUrl(annotation);
    if (url) citations.add(url);
  }
  if (isRecord(choice)) {
    for (const citation of dedupeCitations(choice.citations)) citations.add(citation);
  }
  return Array.from(citations);
}

// 只合并当前消息的附加字段。被推理解析器消费或暂存的文本不能从原消息补回。
export function mergeChatMessageFields(source: unknown, normalized: Record<string, unknown>) {
  if (!isRecord(source)) return normalized;
  const { content, reasoning, reasoning_content, tool_calls, ...fields } = source;
  const message: Record<string, unknown> = { ...fields, ...normalized };
  if (!normalized.content && (content === null || content === '')) message.content = content;
  if (normalized.content === '' && content === undefined) delete message.content;
  if (reasoning_content === null && !normalized.reasoning_content) message.reasoning_content = null;
  if (reasoning !== undefined && typeof reasoning !== 'string') message.reasoning = reasoning;
  if (Array.isArray(tool_calls) && Array.isArray(normalized.tool_calls)) {
    message.tool_calls = normalized.tool_calls.map((call, index) => {
      const original = tool_calls[index];
      if (!isRecord(original) || !isRecord(call)) return call;
      return {
        ...original,
        ...call,
        ...(isRecord(call.function) ? { function: { ...asRecord(original.function), ...call.function } } : {}),
      };
    });
  } else if (tool_calls !== undefined && normalized.tool_calls === undefined) {
    message.tool_calls = tool_calls;
  }
  return message;
}

function chatReasoning(message: Record<string, unknown>, fallback: string) {
  return (typeof message.reasoning_content === 'string' && message.reasoning_content)
    || (typeof message.reasoning === 'string' && message.reasoning)
    || fallback;
}

export function extractChatChoices(payload: unknown): OpenAiChatChoice[] {
  const record = asRecord(payload);
  if (!record || !Array.isArray(record.choices)) return [];

  const sharedCitations = dedupeCitations(record.citations);
  const choices: OpenAiChatChoice[] = [];

  for (const [index, choice] of record.choices.entries()) {
    const choiceRecord = asRecord(choice);
    if (!choiceRecord) continue;
    const message = asRecord(choiceRecord.message) ?? asRecord(choiceRecord.delta) ?? {};
    const parsed = extractTextAndReasoning(message.content ?? message.text ?? message.output_text ?? '', 'openai-chat');
    const toolCalls = collectToolCalls(message.tool_calls);
    const annotations = extractChoiceAnnotations(choiceRecord);
    const citations = extractChoiceCitations(choiceRecord, sharedCitations);
    const finishReason = typeof choiceRecord.finish_reason === 'string' && choiceRecord.finish_reason.length > 0
      ? choiceRecord.finish_reason
      : (toolCalls.length > 0 ? 'tool_calls' : 'stop');

    const choiceIndex = parseFiniteNumber(choiceRecord.index);
    choices.push({
      source: choiceRecord,
      index: choiceIndex !== undefined ? Math.max(0, Math.trunc(choiceIndex)) : index,
      ...(message.role === 'assistant' ? { role: 'assistant' as const } : {}),
      content: parsed.content,
      reasoningContent: chatReasoning(message, parsed.reasoning),
      toolCalls,
      finishReason,
      ...(annotations.length > 0 ? { annotations } : {}),
      ...(citations.length > 0 ? { citations } : {}),
    });
  }

  return choices.sort((left, right) => left.index - right.index);
}

export function extractChatChoiceEvents(
  payload: unknown,
  normalize: (choice: Record<string, unknown>, index: number) => NormalizedStreamEvent,
): OpenAiChatChoiceDelta[] {
  const record = asRecord(payload);
  if (!record || !Array.isArray(record.choices)) return [];

  const sharedCitations = dedupeCitations(record.citations);
  const choiceEvents: OpenAiChatChoiceDelta[] = [];

  for (const [index, choice] of record.choices.entries()) {
    const choiceRecord = asRecord(choice);
    if (!choiceRecord) continue;
    const rawIndex = parseFiniteNumber(choiceRecord.index);
    const choiceIndex = rawIndex !== undefined ? Math.max(0, Math.trunc(rawIndex)) : index;
    const event = normalize(choiceRecord, choiceIndex);
    const message = asRecord(choiceRecord.message);
    const toolCallDeltas = event.toolCallDeltas ?? collectToolCallDeltas(message?.tool_calls);
    const annotations = extractChoiceAnnotations(choiceRecord);
    const citations = extractChoiceCitations(choiceRecord, sharedCitations);
    choiceEvents.push({
      ...event,
      source: choiceRecord,
      index: choiceIndex,
      ...(message && !event.reasoningDelta ? { reasoningDelta: chatReasoning(message, '') || undefined } : {}),
      ...(typeof choiceRecord.finish_reason === 'string' && choiceRecord.finish_reason.trim()
        ? { finishReason: event.finishReason || choiceRecord.finish_reason }
        : {}),
      ...(toolCallDeltas ? { toolCallDeltas } : {}),
      ...(annotations.length > 0 ? { annotations } : {}),
      ...(citations.length > 0 ? { citations } : {}),
    });
  }

  return choiceEvents;
}

function extractAnnotationsFromPayload(payload: Record<string, unknown>): Array<Record<string, unknown>> {
  const collected: Array<Record<string, unknown>> = [];
  const append = (value: unknown) => {
    for (const item of dedupeAnnotations(value)) {
      collected.push(item);
    }
  };

  append(payload.annotations);

  const choices = Array.isArray(payload.choices) ? payload.choices : [];
  for (const choice of choices) {
    const choiceRecord = asRecord(choice);
    if (!choiceRecord) continue;
    append(asRecord(choiceRecord.message)?.annotations);
    append(asRecord(choiceRecord.delta)?.annotations);
  }

  return dedupeAnnotations(collected);
}

function extractCitationsFromPayload(
  payload: Record<string, unknown>,
  annotations: Array<Record<string, unknown>>,
): string[] {
  const citations = new Set<string>();

  for (const citation of dedupeCitations(payload.citations)) {
    citations.add(citation);
  }

  const transformerMetadata = fromTransformerMetadataRecord(
    payload.transformer_metadata ?? payload.transformerMetadata,
  );
  if (transformerMetadata) {
    for (const citation of dedupeCitations(transformerMetadata.citations)) {
      citations.add(citation);
    }
  }

  for (const annotation of annotations) {
    const url = annotationUrl(annotation);
    if (url) citations.add(url);
  }

  return Array.from(citations);
}

export function extractChatUsageDetails(payload: Record<string, unknown>): OpenAiChatUsageDetails | undefined {
  const usage = asRecord(payload.usage) ?? asRecord(asRecord(payload.response)?.usage);
  if (!usage) return undefined;

  const promptDetails = toNumericRecord(
    usage.prompt_tokens_details
    ?? usage.promptTokensDetails
    ?? usage.input_tokens_details,
  );
  const completionDetails = toNumericRecord(
    usage.completion_tokens_details
    ?? usage.completionTokensDetails
    ?? usage.output_tokens_details,
  );
  if (!promptDetails && !completionDetails) return undefined;

  return {
    ...(promptDetails ? { prompt_tokens_details: promptDetails } : {}),
    ...(completionDetails ? { completion_tokens_details: completionDetails } : {}),
  };
}

export function mergeChatUsageDetails(
  base: OpenAiChatUsageDetails | undefined,
  next: OpenAiChatUsageDetails | undefined,
): OpenAiChatUsageDetails | undefined {
  if (!base && !next) return undefined;

  const mergeNumericMaps = (
    left: Record<string, number> | undefined,
    right: Record<string, number> | undefined,
  ): Record<string, number> | undefined => {
    if (!left && !right) return undefined;
    return Object.fromEntries(
      Array.from(new Set([...Object.keys(left || {}), ...Object.keys(right || {})]))
        .map((key) => [key, Math.max(left?.[key] || 0, right?.[key] || 0)]),
    );
  };

  return {
    ...(mergeNumericMaps(base?.prompt_tokens_details, next?.prompt_tokens_details)
      ? { prompt_tokens_details: mergeNumericMaps(base?.prompt_tokens_details, next?.prompt_tokens_details)! }
      : {}),
    ...(mergeNumericMaps(base?.completion_tokens_details, next?.completion_tokens_details)
      ? { completion_tokens_details: mergeNumericMaps(base?.completion_tokens_details, next?.completion_tokens_details)! }
      : {}),
  };
}

export function extractUsagePayload(payload: Record<string, unknown>): Record<string, unknown> | undefined {
  const usage = asRecord(payload.usage) ?? asRecord(asRecord(payload.response)?.usage);
  if (!usage) return undefined;
  const mappedUsage = cloneJsonValue(usage);

  const promptTokens = mappedUsage.prompt_tokens ?? mappedUsage.input_tokens;
  const completionTokens = mappedUsage.completion_tokens ?? mappedUsage.output_tokens;
  if (promptTokens !== undefined) mappedUsage.prompt_tokens = promptTokens;
  if (completionTokens !== undefined) mappedUsage.completion_tokens = completionTokens;
  delete mappedUsage.input_tokens;
  delete mappedUsage.output_tokens;

  const promptDetails = mappedUsage.prompt_tokens_details ?? mappedUsage.input_tokens_details;
  const completionDetails = mappedUsage.completion_tokens_details ?? mappedUsage.output_tokens_details;
  if (promptDetails !== undefined) mappedUsage.prompt_tokens_details = cloneJsonValue(promptDetails);
  if (completionDetails !== undefined) mappedUsage.completion_tokens_details = cloneJsonValue(completionDetails);
  delete mappedUsage.input_tokens_details;
  delete mappedUsage.output_tokens_details;

  return mappedUsage;
}

export function extractChatResponseExtras(payload: unknown): Pick<
  OpenAiChatNormalizedFinalResponse,
  'annotations' | 'citations' | 'usageDetails' | 'usagePayload'
> & Pick<OpenAiChatNormalizedStreamEvent, 'annotations' | 'citations' | 'usageDetails' | 'usagePayload'> {
  const record = asRecord(payload);
  if (!record) return {};

  const annotations = extractAnnotationsFromPayload(record);
  const citations = extractCitationsFromPayload(record, annotations);
  const usageDetails = extractChatUsageDetails(record);
  const usagePayload = extractUsagePayload(record);

  return {
    ...(annotations.length > 0 ? { annotations } : {}),
    ...(citations.length > 0 ? { citations } : {}),
    ...(usageDetails ? { usageDetails } : {}),
    ...(usagePayload ? { usagePayload } : {}),
  };
}

export function extractChatRequestMetadata(body: unknown): OpenAiChatRequestMetadata | undefined {
  const raw = asRecord(body);
  if (!raw) return undefined;

  const streamOptions = asRecord(raw.stream_options) ?? asRecord(raw.streamOptions);
  const modalities = Array.isArray(raw.modalities)
    ? raw.modalities.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    : undefined;
  const audio = asRecord(raw.audio) as OpenAiChatRequestMetadata['audio'] | null;
  const reasoningBudget = parseFiniteNumber(raw.reasoning_budget);
  const topLogprobs = parseFiniteNumber(raw.top_logprobs);
  const logitBias = toNumericRecord(raw.logit_bias);
  const metadata: OpenAiChatRequestMetadata = {
    ...(modalities && modalities.length > 0 ? { modalities } : {}),
    ...(audio ? { audio } : {}),
    ...(typeof raw.reasoning_effort === 'string' ? { reasoningEffort: raw.reasoning_effort } : {}),
    ...(reasoningBudget !== undefined ? { reasoningBudget } : {}),
    ...(typeof raw.reasoning_summary === 'string' ? { reasoningSummary: raw.reasoning_summary } : {}),
    ...(typeof raw.service_tier === 'string' ? { serviceTier: raw.service_tier } : {}),
    ...(topLogprobs !== undefined ? { topLogprobs } : {}),
    ...(logitBias ? { logitBias } : {}),
    ...(typeof raw.prompt_cache_key === 'string' ? { promptCacheKey: raw.prompt_cache_key } : {}),
    ...(typeof raw.safety_identifier === 'string' ? { safetyIdentifier: raw.safety_identifier } : {}),
    ...(typeof raw.verbosity === 'string' ? { verbosity: raw.verbosity } : {}),
    ...(raw.response_format !== undefined ? { responseFormat: raw.response_format } : {}),
    ...(streamOptions && streamOptions.include_usage !== undefined
      ? { streamOptionsIncludeUsage: Boolean(streamOptions.include_usage) }
      : {}),
  };

  return Object.keys(metadata).length > 0 ? metadata : undefined;
}
