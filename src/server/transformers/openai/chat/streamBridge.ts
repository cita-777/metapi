import { serializeSse } from '../../shared/streamEvents.js';
import { isRecord } from '../../../shared/values.js';
import {
  buildOpenAiStreamChunk,
  createClaudeDownstreamContext,
  createStreamTransformContext,
  normalizeUpstreamStreamEvent,
  pullSseEventsWithDone,
  serializeStreamDone,
  type ClaudeDownstreamContext,
  type StreamTransformContext,
} from '../../shared/normalized.js';
import { extractChatChoiceEvents, extractChatResponseExtras, mergeChatMessageFields } from './helpers.js';
import type { OpenAiChatChoiceDelta, OpenAiChatNormalizedStreamEvent } from './model.js';

const choiceContexts = new WeakMap<StreamTransformContext, Map<number, StreamTransformContext>>();

function choiceContext(context: StreamTransformContext, index: number) {
  if (index === 0) return context;
  let contexts = choiceContexts.get(context);
  if (!contexts) {
    contexts = new Map();
    choiceContexts.set(context, contexts);
  }
  let choice = contexts.get(index);
  if (!choice) {
    choice = createStreamTransformContext(context.model);
    contexts.set(index, choice);
  }
  return choice;
}

export const openAiChatStream = {
  createContext(modelName: string): StreamTransformContext {
    return createStreamTransformContext(modelName);
  },
  normalizeEvent(
    payload: unknown,
    context: StreamTransformContext,
    modelName: string,
    nativeChat = isRecord(payload) && Array.isArray(payload.choices),
  ): OpenAiChatNormalizedStreamEvent {
    const extras = extractChatResponseExtras(payload);
    if (!nativeChat || !isRecord(payload) || (!Array.isArray(payload.choices) && typeof payload.type === 'string')) {
      return { ...normalizeUpstreamStreamEvent(payload, context, modelName), ...extras };
    }

    // 每个 choice 独立维护跨块状态，块级标识沿用当前流，不能被其他 choice 的旧值覆盖。
    const choiceEvents = extractChatChoiceEvents(payload, (choice, index) => {
      const state = choiceContext(context, index);
      if (state !== context) {
        state.id = context.id;
        state.model = context.model;
        state.created = context.created;
      }
      const normalized = normalizeUpstreamStreamEvent(
        Array.isArray(payload.choices) && payload.choices.length === 1 ? payload : { ...payload, choices: [choice] },
        state,
        modelName,
        'openai-chat',
      );
      if (state !== context) {
        context.id = state.id;
        context.model = state.model;
        context.created = state.created;
      }
      return normalized;
    });
    const { index: choiceIndex, source: _source, ...primary } = choiceEvents[0] ?? {};
    return { ...primary, choiceIndex, choiceEvents, ...extras, chatPayload: payload };
  },
  serializeEvent(
    event: OpenAiChatNormalizedStreamEvent,
    context: StreamTransformContext,
    _downstreamContext?: ClaudeDownstreamContext,
  ): string[] {
    const source = event.chatPayload;
    if (source && event.choiceEvents?.length === 0) {
      return [serializeSse('', source.model === undefined ? source : { ...source, model: context.model })];
    }

    const deltas: OpenAiChatChoiceDelta[] = event.choiceEvents ?? [{ ...event, index: event.choiceIndex ?? 0 }];
    const choices = deltas.flatMap((choice) => {
      const chunk = buildOpenAiStreamChunk(choiceContext(context, choice.index), choice);
      if (!chunk && !choice.source) return [];
      const { message, delta: sourceDelta, ...original } = choice.source ?? {};
      const delta = chunk?.choices[0].delta ?? {};
      if (choice.annotations?.length) delta.annotations = choice.annotations;
      const finish = choice.finishReason ?? original.finish_reason;
      return [{
        ...original,
        index: choice.index,
        ...(sourceDelta !== undefined || message !== undefined || chunk
          ? { delta: mergeChatMessageFields(sourceDelta ?? message, delta) }
          : {}),
        ...(!choice.source || finish !== undefined ? { finish_reason: finish ?? null } : {}),
      }];
    }).sort((left, right) => left.index - right.index);
    const usage = event.choiceEvents?.length === 0 ? event.usagePayload : undefined;
    if (!choices.length && !usage) return [];
    return [serializeSse('', {
      ...source,
      id: context.id,
      object: 'chat.completion.chunk',
      created: context.created,
      model: context.model,
      choices,
      ...(usage ? { usage } : {}),
      ...(event.citations?.length ? { citations: event.citations } : {}),
    })];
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
