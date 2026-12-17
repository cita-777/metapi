import { serializeSse } from '../../shared/streamEvents.js';
import { isRecord } from '../../../shared/values.js';
import {
  createClaudeDownstreamContext,
  createStreamTransformContext,
  normalizeUpstreamStreamEvent,
  pullSseEventsWithDone,
  serializeNormalizedStreamEvent,
  serializeStreamDone,
  type ClaudeDownstreamContext,
  type StreamTransformContext,
} from '../../shared/normalized.js';
import { extractChatChoiceEvents, extractChatResponseExtras } from './helpers.js';
import type { OpenAiChatNormalizedStreamEvent } from './model.js';

const multiChoiceToolCallState = new WeakMap<
  StreamTransformContext,
  Record<string, { id?: string; name?: string; arguments?: string }>
>();

function getMultiChoiceToolState(
  context: StreamTransformContext,
): Record<string, { id?: string; name?: string; arguments?: string }> {
  const existing = multiChoiceToolCallState.get(context);
  if (existing) return existing;
  const created: Record<string, { id?: string; name?: string; arguments?: string }> = {};
  multiChoiceToolCallState.set(context, created);
  return created;
}

export const openAiChatStream = {
  createContext(modelName: string): StreamTransformContext {
    return createStreamTransformContext(modelName);
  },
  normalizeEvent(payload: unknown, context: StreamTransformContext, modelName: string): OpenAiChatNormalizedStreamEvent {
    const normalized = normalizeUpstreamStreamEvent(payload, context, modelName);
    const choiceEvents = extractChatChoiceEvents(payload);
    const primaryChoice = choiceEvents[0];
    const normalizedChoiceEvents = choiceEvents.map((choiceEvent, index) => (
      index === 0
        ? {
          ...choiceEvent,
          role: normalized.role !== undefined ? normalized.role : choiceEvent.role,
          contentDelta: normalized.contentDelta,
          reasoningDelta: normalized.reasoningDelta,
          toolCallDeltas: normalized.toolCallDeltas !== undefined
            ? normalized.toolCallDeltas
            : choiceEvent.toolCallDeltas,
          finishReason: normalized.finishReason !== undefined
            ? normalized.finishReason
            : choiceEvent.finishReason,
        }
        : choiceEvent
    ));
    return {
      ...normalized,
      ...(primaryChoice
        ? {
          choiceIndex: primaryChoice.index,
          annotations: primaryChoice.annotations,
          citations: primaryChoice.citations,
        }
        : {}),
      ...(normalizedChoiceEvents.length > 0 ? { choiceEvents: normalizedChoiceEvents } : {}),
      ...extractChatResponseExtras(payload),
    };
  },
  serializeEvent(
    event: OpenAiChatNormalizedStreamEvent,
    context: StreamTransformContext,
    downstreamContext?: ClaudeDownstreamContext,
  ): string[] {
    if (
      event.choiceEvents?.length
      && (event.choiceEvents.length > 1 || event.choiceEvents[0].index !== 0)
    ) {
      const usagePayload = event.usagePayload
        ? {
          ...event.usagePayload,
          ...(event.usageDetails?.prompt_tokens_details
            ? { prompt_tokens_details: event.usageDetails.prompt_tokens_details }
            : {}),
          ...(event.usageDetails?.completion_tokens_details
            ? { completion_tokens_details: event.usageDetails.completion_tokens_details }
            : {}),
        }
        : undefined;
      return [`data: ${JSON.stringify({
        id: context.id || `chatcmpl-${Date.now()}`,
        object: 'chat.completion.chunk',
        created: context.created,
        model: context.model,
        choices: event.choiceEvents
          .map((choiceEvent) => {
            const delta: Record<string, unknown> = {};
            if (choiceEvent.role) delta.role = choiceEvent.role;
            if (choiceEvent.contentDelta !== undefined) delta.content = choiceEvent.contentDelta;
            if (choiceEvent.reasoningDelta) delta.reasoning_content = choiceEvent.reasoningDelta;
            if (choiceEvent.toolCallDeltas?.length) {
              const toolState = getMultiChoiceToolState(context);
              delta.tool_calls = choiceEvent.toolCallDeltas.map((toolCall) => {
                const toolIndex = Number.isFinite(toolCall.index) ? Math.max(0, Math.trunc(toolCall.index)) : 0;
                const stateKey = `${choiceEvent.index}:${toolIndex}`;
                const existing = toolState[stateKey] || {};
                toolState[stateKey] = {
                  ...(toolCall.id || existing.id ? { id: toolCall.id || existing.id } : {}),
                  ...(toolCall.name || existing.name ? { name: toolCall.name || existing.name } : {}),
                  arguments: `${existing.arguments || ''}${toolCall.argumentsDelta ?? ''}`,
                };

                const functionPayload: Record<string, unknown> = {};
                if (toolCall.name) functionPayload.name = toolCall.name;
                if (toolCall.argumentsDelta !== undefined) functionPayload.arguments = toolCall.argumentsDelta;

                return {
                  index: toolIndex,
                  ...(toolCall.id ? { id: toolCall.id } : {}),
                  ...(toolCall.id || toolCall.name ? { type: 'function' } : {}),
                  ...(Object.keys(functionPayload).length > 0 ? { function: functionPayload } : {}),
                };
              });
            }
            if (choiceEvent.annotations?.length) {
              delta.annotations = choiceEvent.annotations;
            }

            return {
              index: choiceEvent.index,
              delta,
              finish_reason: choiceEvent.finishReason ?? null,
            };
          })
          .sort((left, right) => left.index - right.index),
        ...(event.citations?.length ? { citations: event.citations } : {}),
        ...(usagePayload && Object.keys(usagePayload).length > 0 ? { usage: usagePayload } : {}),
      })}\n\n`];
    }

    const lines = serializeNormalizedStreamEvent(
      'openai',
      event,
      context,
      downstreamContext ?? createClaudeDownstreamContext(),
    );

    if (
      !event.annotations?.length
      && !event.citations?.length
      && !event.usagePayload
      && !event.usageDetails
    ) {
      return lines;
    }

    for (const [index, line] of lines.entries()) {
      const payload: Record<string, unknown> = JSON.parse(line.slice('data: '.length));
      if (event.citations?.length) {
        payload.citations = event.citations;
      }

      const firstChoice = Array.isArray(payload.choices) ? payload.choices[0] : null;
      if (event.annotations?.length && isRecord(firstChoice) && isRecord(firstChoice.delta)) {
        firstChoice.delta.annotations = event.annotations;
      }

      if (event.usagePayload || event.usageDetails) {
        payload.usage = {
          ...event.usagePayload,
          ...(event.usageDetails?.prompt_tokens_details
            ? { prompt_tokens_details: event.usageDetails.prompt_tokens_details }
            : {}),
          ...(event.usageDetails?.completion_tokens_details
            ? { completion_tokens_details: event.usageDetails.completion_tokens_details }
            : {}),
        };
      }

      lines[index] = `data: ${JSON.stringify(payload)}\n\n`;
    }

    return lines;
  },
  serializeError(message: string): string {
    return serializeSse('', { type: 'error', error: { message } });
  },
  serializeDone(
    context: StreamTransformContext,
    downstreamContext?: ClaudeDownstreamContext,
  ): string[] {
    return serializeStreamDone(
      'openai',
      context,
      downstreamContext ?? createClaudeDownstreamContext(),
    );
  },
  pullSseEvents(buffer: string) {
    return pullSseEventsWithDone(buffer);
  },
};
