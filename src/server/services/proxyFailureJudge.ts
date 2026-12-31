import { truncateNonNegativeInteger } from '../shared/numbers.js';
import { asRecord, isNonEmptyString as hasNonEmptyString, isRecord } from '../shared/values.js';
import { hasChatRefusalOrAudio, readChatReasoning } from '../transformers/shared/messageText.js';
import { hasBlockingFeedback, normalizeStopReason } from '../transformers/shared/normalized.js';
import { config } from '../config.js';
import { pullSseDataEvents } from './proxyUsageParser.js';

type FailureResult = {
  status: number;
  reason: string;
};

type UsageSummary = {
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
};

function normalizeKeywords(values: string[]): string[] {
  return values
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .map((item) => item.toLowerCase());
}

function hasToolCallLike(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return false;
}

function hasToolCalls(value: Record<string, unknown>): boolean {
  return hasToolCallLike(value.tool_calls) || hasToolCallLike(value.toolCalls)
    || hasToolCallLike(value.function_call) || hasToolCallLike(value.functionCall);
}

function hasTextPart(part: unknown): boolean {
  return isRecord(part) && (hasNonEmptyString(part.text)
    || hasNonEmptyString(part.output_text) || hasNonEmptyString(part.content));
}

function hasChatContent(value: unknown): boolean {
  return isRecord(value) && (hasNonEmptyString(value.content) || hasChatRefusalOrAudio(value)
    || hasNonEmptyString(readChatReasoning(value)) || hasToolCalls(value));
}

function hasChoiceContent(choice: unknown): boolean {
  if (!isRecord(choice)) return false;
  const content = asRecord(choice.message)?.content;
  return normalizeStopReason(choice.finish_reason) === 'content_filter'
    || hasNonEmptyString(choice.text) || hasNonEmptyString(choice.completion)
    || hasNonEmptyString(choice.output_text) || hasToolCalls(choice)
    || hasChatContent(choice.message) || hasChatContent(choice.delta)
    || (Array.isArray(content) && content.some(hasTextPart));
}

function isToolType(type: unknown): boolean {
  const name = String(type || '').toLowerCase();
  return name.includes('function_call') || name.includes('tool_call');
}

function hasContentPart(part: unknown): boolean {
  return hasTextPart(part) || (isRecord(part) && isToolType(part.type));
}

function hasResponseOutput(item: unknown): boolean {
  if (!isRecord(item)) return false;
  if (isToolType(item.type) || hasToolCalls(item)
    || hasNonEmptyString(item.text) || hasNonEmptyString(item.output_text)) return true;
  return Array.isArray(item.content) && item.content.some((part: unknown) =>
    hasContentPart(part) || (isRecord(part) && String(part.type).toLowerCase() === 'refusal'
      && hasNonEmptyString(part.refusal)));
}

function hasCompletionContentFromPayload(payload: unknown): boolean {
  if (!isRecord(payload)) return false;
  if (payload.type === 'message' && payload.stop_reason === 'refusal') return true;
  if (payload.status === 'incomplete' && asRecord(payload.incomplete_details)?.reason === 'content_filter') return true;
  if (payload.type === 'response.refusal.done' && hasNonEmptyString(payload.refusal)) return true;
  if ((payload.type === 'response.completed' || payload.type === 'response.incomplete') && isRecord(payload.response)) {
    return hasCompletionContentFromPayload(payload.response);
  }
  if (hasBlockingFeedback(payload.promptFeedback) || (Array.isArray(payload.candidates)
    && payload.candidates.some((c: unknown) => normalizeStopReason(asRecord(c)?.finishReason) === 'content_filter'))) return true;

  if (Array.isArray(payload.choices) && (payload.choices.some(hasChoiceContent) || hasChoiceContent(payload))) return true;
  if (Array.isArray(payload.output) && payload.output.some(hasResponseOutput)) return true;
  if (Array.isArray(payload.content) && payload.content.some(hasContentPart)) return true;
  return hasNonEmptyString(payload.output_text) || hasNonEmptyString(payload.outputText)
    || hasNonEmptyString(payload.delta) || hasNonEmptyString(payload.text) || hasToolCalls(payload);
}

function detectHasUpstreamOutput(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;

  try {
    const parsed = JSON.parse(trimmed);
    return hasCompletionContentFromPayload(parsed);
  } catch {
    // Important: don't trim before SSE parsing, otherwise `data: [DONE]\n\n` can be lost.
    const pulled = pullSseDataEvents(text);
    if (pulled.events.length > 0) {
      for (const event of pulled.events) {
        const payload = event.trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          const parsedEvent = JSON.parse(payload);
          if (hasCompletionContentFromPayload(parsedEvent)) return true;
        } catch {
          // Non-JSON payload still counts as upstream output.
          return true;
        }
      }
      // SSE payloads exist but none contain output.
      return false;
    }

    // Looks like SSE but contains no non-DONE payloads.
    if (text.includes('data:')) return false;

    // Not JSON and not SSE: assume it's plain text output.
    return true;
  }
}

export function detectProxyFailure(input: {
  rawText: string;
  usage?: UsageSummary | null;
}): FailureResult | null {
  const { rawText } = input;
  const keywords = normalizeKeywords(config.proxyErrorKeywords);
  if (keywords.length > 0) {
    const normalizedText = rawText.toLowerCase();
    const matched = keywords.find((keyword) => normalizedText.includes(keyword));
    if (matched) {
      return {
        status: 502,
        reason: `Upstream response matched failure keyword: ${matched}`,
      };
    }
  }

  if (config.proxyEmptyContentFailEnabled) {
    const completionTokens = truncateNonNegativeInteger(input.usage?.completionTokens);
    const hasOutput = detectHasUpstreamOutput(rawText);

    if (!hasOutput && completionTokens <= 0) {
      return {
        status: 502,
        reason: 'Upstream returned empty content',
      };
    }
  }

  return null;
}
