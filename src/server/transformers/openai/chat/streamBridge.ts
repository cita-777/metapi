import { serializeSse } from '../../shared/streamEvents.js';
import { flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import { isRecord } from '../../../shared/values.js';
import {
  buildOpenAiStreamChunk,
  createClaudeDownstreamContext,
  createStreamTransformContext,
  normalizeChatStreamChoice,
  normalizeUpstreamStreamEvent,
  pullSseEventsWithDone,
  serializeStreamDone,
  updateChatStreamIdentity,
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

// 真实结束和补发结束共用同一个出口。先把尾部计入归一化事件，聚合和序列化才能看到相同的文本。
function flushFinishingChoices(choices: OpenAiChatChoiceDelta[], context: StreamTransformContext) {
  for (const choice of choices) {
    if (!choice.finishReason) continue;
    if (flushThinkTagDelta(choiceContext(context, choice.index).thinkTagParser, choice)) {
      choice.flushBeforeFinish = true;
    }
  }
}

function* choiceParsers(context: StreamTransformContext) {
  yield [0, context.thinkTagParser] as const;
  for (const [index, choice] of choiceContexts.get(context) ?? []) {
    yield [index, choice.thinkTagParser] as const;
  }
}

export const openAiChatStream = {
  flushFinishingChoices,
  choiceParsers,
  flushPending(context: StreamTransformContext): string[] {
    const tails: OpenAiChatChoiceDelta[] = [];
    for (const [index, parser] of choiceParsers(context)) {
      const tail: OpenAiChatChoiceDelta = { index };
      if (flushThinkTagDelta(parser, tail)) tails.push(tail);
    }
    return tails.length ? openAiChatStream.serializeEvent({ choiceEvents: tails }, context) : [];
  },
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

    // 空 choices 也能提供流标识。标签和工具调用仍由各 choice 独立维护。
    updateChatStreamIdentity(payload, context);
    const choiceEvents = extractChatChoiceEvents(payload, (choice, index) => (
      normalizeChatStreamChoice(choice, choiceContext(context, index), 'openai-chat')
    ));
    flushFinishingChoices(choiceEvents, context);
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
    const beforeFinish: Array<{ index: number; delta: Record<string, unknown> }> = [];
    const choices = deltas.flatMap((choice) => {
      const chunk = buildOpenAiStreamChunk(choiceContext(context, choice.index), choice);
      if (!chunk && !choice.source) return [];
      const { message, delta: sourceDelta, ...original } = choice.source ?? {};
      let delta = chunk?.choices[0].delta ?? {};
      if (choice.flushBeforeFinish) {
        const { role, content, reasoning_content, ...rest } = delta;
        beforeFinish.push({ index: choice.index, delta: { role, content, reasoning_content } });
        delta = rest;
      }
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
    const base = {
      id: context.id,
      object: 'chat.completion.chunk',
      created: context.created,
      model: context.model,
    };
    const lines: string[] = [];
    if (beforeFinish.length) {
      lines.push(serializeSse('', { ...base, choices: beforeFinish.sort((a, b) => a.index - b.index) }));
    }
    lines.push(serializeSse('', {
      ...source,
      ...base,
      choices,
      ...(usage ? { usage } : {}),
      ...(event.citations?.length ? { citations: event.citations } : {}),
    }));
    return lines;
  },
  serializeError(message: string): string {
    return serializeSse('', { type: 'error', error: { message } });
  },
  serializeDone(
    context: StreamTransformContext,
    downstreamContext?: ClaudeDownstreamContext,
  ): string[] {
    return [
      ...openAiChatStream.flushPending(context),
      ...serializeStreamDone('openai', context, downstreamContext ?? createClaudeDownstreamContext()),
    ];
  },
  pullSseEvents(buffer: string) {
    return pullSseEventsWithDone(buffer);
  },
};
