import { withTimeout } from '../../../shared/async.js';
import { asRecord, asTrimmedString, isRecord, parseJsonSafe } from '../../../shared/values.js';
import { anthropicMessagesTransformer } from '../../anthropic/messages/index.js';
import { createProxyStreamLifecycle } from '../../shared/protocolLifecycle.js';
import { hasChatRefusalOrAudio } from '../../shared/messageText.js';
import { normalizeStopReason, type DownstreamFormat, type ParsedSseEvent, type StreamTransformContext } from '../../shared/normalized.js';
import { createOpenAiChatAggregateState, applyOpenAiChatStreamEvent, unfinishedChatChoices } from './aggregator.js';
import {
  buildNormalizedFinalToOpenAiChatChunks,
  normalizeOpenAiChatFinalToNormalized,
} from './responseBridge.js';
import { openAiChatStream } from './streamBridge.js';
import { geminiUsageDetails } from '../usage.js';
import { config } from '../../../config.js';

type StreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
};

type ChatProxyStreamSessionInput = {
  downstreamFormat: DownstreamFormat;
  modelName: string;
  successfulUpstreamPath: string;
  getStreamUsage?: () => { promptTokens: number; completionTokens: number; totalTokens: number } | undefined;
  onParsedPayload?: (payload: unknown) => void;
  writeLines: (lines: string[]) => void;
  writeRaw: (chunk: string) => void;
};

type ResponseSink = {
  end(): void;
};

type ChatProxyStreamResult = {
  status: 'completed' | 'failed';
  errorMessage: string | null;
};

// Chat 和 Gemini 的用量可能紧跟结束帧。只给相邻帧留出短暂的传输时间，避免长连接占住通道。
const CHAT_USAGE_TAIL_MS = 250;

function hasChatUsage(payload: Record<string, unknown>): boolean {
  return isRecord(payload.usage) && Object.keys(payload.usage).length > 0;
}

// 只看上游的结束信号，不能用转换时补出的 stop 判断是否可以发送最终用量。
export function hasUpstreamCompletion(payload: Record<string, unknown>, sseEvent?: string): boolean {
  const type = asTrimmedString(payload.type) || sseEvent || '';
  const response = asRecord(payload.response);
  if (isRecord(payload.error) || isRecord(response?.error) || payload.status === 'failed') return false;
  if (type === 'message_stop') return true;
  if (type.startsWith('response.') || response || payload.object === 'response' || Array.isArray(payload.output)) {
    const status = asTrimmedString(response?.status ?? payload.status).toLowerCase();
    // 旧式终帧可由事件名补足缺省状态，裸对象必须显式完成。
    if (type === 'response.completed') return !status || status === 'completed';
    return sseEvent === undefined && !type.startsWith('response.') && status === 'completed';
  }

  let rawReason: unknown;
  if (Array.isArray(payload.choices)) rawReason = payload.choices[0]?.finish_reason;
  else if (Array.isArray(payload.candidates)) rawReason = payload.candidates[0]?.finishReason || payload.finishReason;
  else if (sseEvent === undefined && type === 'message') rawReason = payload.stop_reason;
  else return false;
  const reason = normalizeStopReason(rawReason);
  return reason !== null && reason !== 'error';
}

export function hasMeaningfulChatAggregateOutput(chatAggregateState: ReturnType<typeof createOpenAiChatAggregateState> | null) {
  if (!chatAggregateState) return false;
  for (const choice of chatAggregateState.choices.values()) {
    if (choice.content.length > 0) return true;
    if (choice.reasoning.length > 0) return true;
    if (choice.hasRefusalOrAudio) return true;
    if (choice.toolCalls.size > 0) return true;
  }
  return false;
}

export function createChatProxyStreamSession(input: ChatProxyStreamSessionInput) {
  const nativeChat = input.successfulUpstreamPath.endsWith('/chat/completions');
  const geminiStream = input.successfulUpstreamPath.includes(':streamGenerateContent');
  const messages = input.downstreamFormat === 'claude';
  const downstreamTransformer = messages
    ? anthropicMessagesTransformer
    : {
      createStreamContext: openAiChatStream.createContext,
      transformStreamEvent: (payload: unknown, context: StreamTransformContext, model: string) =>
        openAiChatStream.normalizeEvent(payload, context, model, nativeChat),
      serializeStreamEvent: openAiChatStream.serializeEvent,
      serializeDone: openAiChatStream.serializeDone,
      pullSseEvents: openAiChatStream.pullSseEvents,
    };
  const streamContext = downstreamTransformer.createStreamContext(input.modelName);
  const claudeContext = anthropicMessagesTransformer.createDownstreamContext();
  const chatAggregateState = input.downstreamFormat === 'openai'
    ? createOpenAiChatAggregateState()
    : null;
  let finalized = false;
  let upstreamCompleted = false;
  const completed: ChatProxyStreamResult = { status: 'completed', errorMessage: null };
  const expectedEnd = nativeChat ? 'finish_reason or [DONE]'
    : input.successfulUpstreamPath.endsWith('/responses') ? 'response.completed' : 'message_stop';
  let terminalResult: ChatProxyStreamResult = messages
    ? { status: 'failed', errorMessage: `upstream stream closed before ${expectedEnd}` }
    : completed;
  let terminalNormalizedFinal: ReturnType<typeof normalizeOpenAiChatFinalToNormalized> | null = null;
  let forwardedDownstreamOutput = false;
  const pendingWrites: string[] = [];

  const extractFailureMessage = (payload: unknown, fallback = 'upstream stream failed'): string => {
    if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
      const record = payload as Record<string, unknown>;
      if (record.error && typeof record.error === 'object' && !Array.isArray(record.error)) {
        const message = (record.error as Record<string, unknown>).message;
        if (typeof message === 'string' && message.trim()) return message.trim();
      }
      if (typeof record.message === 'string' && record.message.trim()) return record.message.trim();
      if (record.response && typeof record.response === 'object' && !Array.isArray(record.response)) {
        const responseError = (record.response as Record<string, unknown>).error;
        if (responseError && typeof responseError === 'object' && !Array.isArray(responseError)) {
          const message = (responseError as Record<string, unknown>).message;
          if (typeof message === 'string' && message.trim()) return message.trim();
        }
      }
    }
    return fallback;
  };

  const markFailed = (payload: unknown, fallbackMessage?: string) => {
    terminalResult = {
      status: 'failed',
      errorMessage: extractFailureMessage(payload, fallbackMessage),
    };
  };

  const hasMeaningfulNormalizedFinalOutput = (): boolean => {
    if (!terminalNormalizedFinal) return false;
    if (terminalNormalizedFinal.choices) {
      return terminalNormalizedFinal.choices.some((choice) => (
        choice.content.length > 0
        || choice.reasoningContent.length > 0
        || hasChatRefusalOrAudio(choice.source?.message ?? choice.source?.delta)
        || choice.toolCalls.some((toolCall) => toolCall.id || toolCall.name || toolCall.arguments)
      ));
    }
    if (terminalNormalizedFinal.content.length > 0) return true;
    if (terminalNormalizedFinal.reasoningContent.length > 0) return true;
    return terminalNormalizedFinal.toolCalls.some((toolCall) => toolCall.id || toolCall.name || toolCall.arguments);
  };

  const flushPendingWrites = () => {
    if (pendingWrites.length <= 0) return;
    input.writeLines([...pendingWrites]);
    pendingWrites.length = 0;
  };

  const emitLines = (lines: string[], options?: { meaningful?: boolean; force?: boolean }) => {
    if (lines.length <= 0) return;
    if (input.downstreamFormat !== 'openai') {
      input.writeLines(lines);
      return;
    }
    if (forwardedDownstreamOutput) {
      input.writeLines(lines);
      return;
    }
    if (options?.force) {
      pendingWrites.length = 0;
      forwardedDownstreamOutput = true;
      input.writeLines(lines);
      return;
    }
    if (options?.meaningful) {
      forwardedDownstreamOutput = true;
      flushPendingWrites();
      input.writeLines(lines);
      return;
    }
    pendingWrites.push(...lines);
  };

  const emitRaw = (chunk: string, options?: { meaningful?: boolean; force?: boolean }) => {
    if (!chunk) return;
    if (input.downstreamFormat !== 'openai') {
      input.writeRaw(chunk);
      return;
    }
    if (forwardedDownstreamOutput) {
      input.writeRaw(chunk);
      return;
    }
    if (options?.force) {
      pendingWrites.length = 0;
      forwardedDownstreamOutput = true;
      input.writeRaw(chunk);
      return;
    }
    if (options?.meaningful) {
      forwardedDownstreamOutput = true;
      flushPendingWrites();
      input.writeRaw(chunk);
      return;
    }
    pendingWrites.push(chunk);
  };

  const shouldFailEmptyChatCompletion = (): boolean => {
    if (!config.proxyEmptyContentFailEnabled) return false;
    if (input.downstreamFormat !== 'openai') return false;
    if (terminalResult.status === 'failed') return false;
    if (hasMeaningfulChatAggregateOutput(chatAggregateState)) return false;
    if (hasMeaningfulNormalizedFinalOutput()) return false;
    return true;
  };

  const flushInterrupted = () => {
    if (!messages) return emitLines(openAiChatStream.flushPending(streamContext), { meaningful: true });
    if (claudeContext.doneSent) return;
    const lines = anthropicMessagesTransformer.stream.flushInterrupted(streamContext, claudeContext);
    if (lines.length) input.writeLines(lines);
  };

  const finalize = () => {
    if (finalized) return;
    finalized = true;

    const pending = chatAggregateState && terminalResult.status !== 'failed'
      ? unfinishedChatChoices(chatAggregateState)
      : [];
    if (chatAggregateState && pending.length) {
      openAiChatStream.flushFinishingChoices(pending, streamContext);
      applyOpenAiChatStreamEvent(chatAggregateState, { choiceEvents: pending });
    }

    if (shouldFailEmptyChatCompletion()) {
      markFailed({
        error: {
          message: 'Upstream returned empty content',
        },
      }, 'Upstream returned empty content');
      return;
    }

    if (input.downstreamFormat === 'openai' && !forwardedDownstreamOutput) {
      forwardedDownstreamOutput = true;
      flushPendingWrites();
    }

    // 中途结束时由 Messages 转换器确认工具输入是否完整，不补正常结束帧。
    if (messages && !claudeContext.doneSent) {
      flushInterrupted();
      return;
    }

    if (terminalResult.status !== 'failed' && chatAggregateState) {
      if (pending.length) {
        emitLines(openAiChatStream.serializeEvent({ choiceEvents: pending }, streamContext));
      }
      const usage = !nativeChat && upstreamCompleted ? input.getStreamUsage?.() : undefined;
      if (usage) {
        emitLines(openAiChatStream.serializeEvent({
          choiceEvents: [],
          usagePayload: {
            prompt_tokens: usage.promptTokens,
            completion_tokens: usage.completionTokens,
            total_tokens: usage.totalTokens,
            ...geminiUsageDetails(usage, 'chat'),
          },
        }, streamContext));
      }
    }

    emitLines(downstreamTransformer.serializeDone(streamContext, claudeContext), { meaningful: true });
  };

  const finishMessages = (chatDoneOnly = false) => {
    if (claudeContext.doneSent
      || (chatDoneOnly && !anthropicMessagesTransformer.stream.hasUnfinishedTool(streamContext, claudeContext))) {
      terminalResult = completed;
      finalized = true;
      return;
    }
    markFailed(null, 'Incomplete upstream tool input');
    finalize();
  };

  const handleEventBlock = (eventBlock: ParsedSseEvent): boolean | 'usage' => {
    const errorEvent = eventBlock.event === 'error' || (messages && eventBlock.event === 'response.failed');
    if (eventBlock.data === '[DONE]' && !(messages && errorEvent)) {
      // 只有 Chat 允许单独用 [DONE] 结束。保持原有的中断收尾，不虚构 stop_reason。
      finalize();
      if (messages && nativeChat) finishMessages(true);
      return true;
    }

    let parsedPayload: unknown = null;
    if (messages) {
      const consumed = anthropicMessagesTransformer.consumeSseEventBlock(
        eventBlock,
        streamContext,
        claudeContext,
        input.modelName,
      );
      parsedPayload = consumed.parsedPayload;
      if (parsedPayload && typeof parsedPayload === 'object') {
        input.onParsedPayload?.(parsedPayload);
      }
      if (consumed.handled) {
        if (eventBlock.event === 'error' || (parsedPayload as { type?: string } | null)?.type === 'error') {
          markFailed(parsedPayload);
          finalize();
          input.writeLines(consumed.lines);
          return true;
        }
        if (consumed.lines.length) input.writeLines(consumed.lines);
        if (consumed.done) finishMessages();
        return consumed.done;
      }
      if (errorEvent && !isRecord(parsedPayload)) parsedPayload = { type: 'error' };
    } else {
      parsedPayload = parseJsonSafe(eventBlock.data);
      if (parsedPayload && typeof parsedPayload === 'object') {
        input.onParsedPayload?.(parsedPayload);
      }
    }

    if (parsedPayload && typeof parsedPayload === 'object') {
      const record = parsedPayload as Record<string, unknown>;
      const type = asTrimmedString(record.type) || eventBlock.event;
      const incompleteResponse = messages && (type === 'response.incomplete'
        || (type === 'response.completed' && !hasUpstreamCompletion(record, eventBlock.event)));
      // Chat-compatible gateways may omit the type and emit just { error: { message } }.
      const isFailurePayload = errorEvent || incompleteResponse || record.type === 'response.failed'
        || record.type === 'error' || isRecord(record.error);
      if (isFailurePayload) {
        markFailed(parsedPayload, incompleteResponse ? 'Incomplete upstream response' : undefined);
        if (messages) {
          finalize();
          const error = { type: 'api_error', message: terminalResult.errorMessage };
          input.writeLines([`event: error\ndata: ${JSON.stringify({ type: 'error', error })}\n\n`]);
          return true;
        }
      }
      if (messages && !record.type && type.startsWith('response.')) parsedPayload = { ...record, type };
      const normalizedEvent = isFailurePayload
        ? { finishReason: 'error', done: true }
        : downstreamTransformer.transformStreamEvent(parsedPayload, streamContext, input.modelName);
      if (messages && type === 'response.completed') normalizedEvent.done = true;
      const isTerminalErrorFinish = isFailurePayload || normalizedEvent.finishReason === 'error';
      if (isTerminalErrorFinish && !messages) flushInterrupted();
      if (!isFailurePayload && normalizedEvent.finishReason === 'error') {
        markFailed(parsedPayload);
      }
      if (chatAggregateState) {
        if (!nativeChat) upstreamCompleted ||= hasUpstreamCompletion(record, eventBlock.event);
        applyOpenAiChatStreamEvent(chatAggregateState, normalizedEvent);
      }
      emitLines(
        downstreamTransformer.serializeStreamEvent(normalizedEvent, streamContext, claudeContext),
        {
          meaningful: hasMeaningfulChatAggregateOutput(chatAggregateState),
          force: isTerminalErrorFinish,
        },
      );
      if (isTerminalErrorFinish) {
        finalize();
        return true;
      }
      if (messages && (normalizedEvent.done || normalizedEvent.finishReason)) {
        finishMessages();
        if (claudeContext.doneSent && (geminiStream || (nativeChat && Array.isArray(record.choices) && !hasChatUsage(record)))) {
          return 'usage';
        }
        return true;
      }
      return false;
    }

    if (input.downstreamFormat === 'openai') {
      emitRaw(`data: ${eventBlock.data}\n\n`, { meaningful: true });
      return false;
    }

    input.writeLines(anthropicMessagesTransformer.serializeStreamEvent({
      contentDelta: eventBlock.data,
    }, streamContext, claudeContext));
    return claudeContext.doneSent;
  };

  return {
    consumeUpstreamFinalPayload(payload: unknown, fallbackText: string, response?: ResponseSink): ChatProxyStreamResult {
      // 整包回退有独立的完成语义，不要求 SSE 结束帧。
      terminalResult = completed;
      if (payload && typeof payload === 'object') {
        input.onParsedPayload?.(payload);
      }
      if (isRecord(payload)) {
        const payloadType = payload.type;
        upstreamCompleted = hasUpstreamCompletion(payload);
        if (payloadType === 'response.failed' || payloadType === 'error') {
          markFailed(payload);
        }
      }
      if (input.downstreamFormat === 'openai') {
        const normalizedFinal = normalizeOpenAiChatFinalToNormalized(payload, input.modelName, fallbackText);
        terminalNormalizedFinal = normalizedFinal;
        streamContext.id = normalizedFinal.id;
        streamContext.model = normalizedFinal.model;
        streamContext.created = normalizedFinal.created;
        emitLines(
          buildNormalizedFinalToOpenAiChatChunks(normalizedFinal)
            .map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`),
          { meaningful: hasMeaningfulNormalizedFinalOutput() },
        );
      } else {
        emitLines(
          anthropicMessagesTransformer.serializeUpstreamFinalAsStream(
            payload,
            input.modelName,
            fallbackText,
            streamContext,
            claudeContext,
          ),
          { meaningful: true },
        );
      }
      finalize();
      response?.end();
      return terminalResult;
    },
    async run(reader: StreamReader | null | undefined, response: ResponseSink): Promise<ChatProxyStreamResult> {
      let usageDeadline = 0;
      // 读取和取消共用一个截止时间。不能假设取消操作一定能唤醒在途的 read。
      const bounded = <T>(operation: () => Promise<T>) => usageDeadline
        ? withTimeout(operation, Math.max(0, usageDeadline - Date.now()), 'Chat usage tail timeout')
        : operation();
      const lifecycle = createProxyStreamLifecycle<ParsedSseEvent>({
        reader: reader && messages && (nativeChat || geminiStream) ? {
          read: () => bounded(() => {
            if (usageDeadline && Date.now() >= usageDeadline) throw new Error('Chat usage tail timeout');
            return reader.read();
          }),
          cancel: (reason) => bounded(() => reader.cancel(reason)),
          releaseLock: () => reader.releaseLock(),
        } : reader,
        response: { end() { if (!usageDeadline) response.end(); } },
        pullEvents: (buffer) => downstreamTransformer.pullSseEvents(buffer),
        handleEvent(event) {
          if (usageDeadline) {
            if (Date.now() >= usageDeadline || event.data === '[DONE]'
              || event.event === 'error' || event.event === 'response.failed') return true;
            const payload = parseJsonSafe<unknown>(event.data);
            if (!isRecord(payload)) return false;
            if (payload.error || payload.type === 'error' || payload.type === 'response.failed') return true;
            if (!geminiStream && !hasChatUsage(payload)) return false;
            input.onParsedPayload?.(payload);
            return !geminiStream;
          }
          const result = handleEventBlock(event);
          if (result !== 'usage') return result;
          // message_stop 已发送，立即结束下游响应。后续只采集用量，不能改写成功结果。
          response.end();
          usageDeadline = Date.now() + CHAT_USAGE_TAIL_MS;
          return false;
        },
        onEof: finalize,
        onReadError: flushInterrupted,
      });
      try {
        await lifecycle.run();
      } catch (error) {
        if (!usageDeadline) throw error;
      }
      return terminalResult;
    },
  };
}
