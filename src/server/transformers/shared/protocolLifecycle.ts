import { parseFiniteNumber } from '../../shared/numbers.js';
import { asRecord, asTrimmedString, isRecord, parseJsonSafe } from '../../shared/values.js';
import { geminiGenerateContentStream as gemini } from '../gemini/generate-content/streamBridge.js';
import { normalizeStopReason, type ParsedSseEvent } from './normalized.js';

export function hasPartialToolArguments(value: unknown): boolean {
  return typeof value === 'string' && value.length > 0 && parseJsonSafe(value) === null;
}

export function classifyResponsesStreamEvent(event: ParsedSseEvent | null, payload: unknown) {
  const record = asRecord(payload);
  const type = asTrimmedString(record?.type) || event?.event || '';
  const response = asRecord(record?.response);
  const declaredStatus = response?.status !== undefined ? response.status : record?.status;
  const status = asTrimmedString(declaredStatus);
  const isCompletedEvent = type === 'response.completed' || event?.event === 'response.completed';
  const isIncompleteEvent = type === 'response.incomplete' || event?.event === 'response.incomplete';
  const details = asRecord(response?.incomplete_details ?? record?.incomplete_details);
  // 只检查协议封套。工具结果、参数和消息正文里的 error 是用户数据。
  const isFailureEvent = event?.event === 'error' || event?.event === 'response.failed'
    || type === 'error' || type === 'response.failed' || !!record?.error
    || (type.startsWith('response.') && !!response?.error)
    || (isCompletedEvent && declaredStatus !== undefined && status !== 'completed')
    || (isIncompleteEvent && !!status && status !== 'incomplete');
  return {
    isFailureEvent, isCompletedEvent, isIncompleteEvent,
    filtered: isIncompleteEvent && details?.reason === 'content_filter',
    maxOutputTokens: isIncompleteEvent && details?.reason === 'max_output_tokens',
  };
}

// 整包与整包拆流必须先判断错误，再处理空正文或拒答。只检查协议字段，不进入工具结果。
export function finalResponseFailure(payload: unknown) {
  if (!isRecord(payload)) return null;
  const response = asRecord(payload.response) ?? payload;
  if (response.status === 'failed' || response.error || classifyResponsesStreamEvent(null, payload).isFailureEvent) {
    return { status: 502, reason: 'Upstream returned an error response' };
  }
  const broken = (Array.isArray(response.output) && response.output.some((item) =>
    item?.type === 'function_call' && hasPartialToolArguments(item.arguments)))
    || (Array.isArray(payload.choices) && payload.choices.some((choice) => {
      const calls = choice?.message?.tool_calls;
      return Array.isArray(calls) && calls.some((call) => hasPartialToolArguments(call?.function?.arguments));
    }));
  return broken ? { status: 502, reason: 'Incomplete upstream tool input' } : null;
}

// 只观察原始上游事件。转换后的 stop、工具调用和下游 [DONE] 都不能作为结束证据。
export function createUpstreamStreamCompletion(path: string, expectedChoices = 1) {
  const endpoint = path.split('?')[0];
  const protocol = endpoint.includes(':streamGenerateContent') ? 'gemini'
    : endpoint.endsWith('/chat/completions') || endpoint === '/v1/completions' ? 'chat'
    : endpoint.endsWith('/messages') ? 'messages' : 'responses';
  const expected = {
    chat: 'finish_reason',
    messages: 'message_stop',
    responses: 'response.completed',
    gemini: 'finishReason',
  }[protocol];
  const choices = new Map<number, boolean>();
  const nativeGemini = protocol === 'gemini' ? gemini.createStreamState() : null;
  let terminal = false;
  let limited = false;

  return {
    protocol,
    missing: 'upstream stream closed before ' + expected,
    get limited() { return limited; },
    get confirmed() {
      if (nativeGemini) return !gemini.getStreamFailure(nativeGemini);
      if (protocol !== 'chat') return terminal;
      if (!choices.size || choices.size < expectedChoices) return false;
      return [...choices.values()].every(Boolean);
    },
    acceptDone() {
      // 兼容只给 [DONE] 的单候选 Chat。多候选不能互相代为结束。
      if (protocol === 'chat' && expectedChoices === 1 && choices.size <= 1) return true;
      return this.confirmed;
    },
    observe(payload: Record<string, unknown>, event: ParsedSseEvent) {
      const type = asTrimmedString(payload.type) || event.event;
      const classification = classifyResponsesStreamEvent(event, payload);
      if (classification.isFailureEvent) return classification;
      let failed = false;
      if (protocol === 'chat' && Array.isArray(payload.choices)) {
        for (const [position, choice] of payload.choices.entries()) {
          if (!isRecord(choice)) continue;
          const index = Math.max(0, Math.trunc(parseFiniteNumber(choice.index) ?? position));
          const reason = normalizeStopReason(choice.finish_reason);
          failed ||= reason === 'error';
          limited ||= reason === 'length';
          choices.set(index, !!choices.get(index) || (reason !== null && reason !== 'error'));
        }
      } else if (protocol === 'messages') {
        const reason = normalizeStopReason(asRecord(payload.delta)?.stop_reason ?? payload.stop_reason);
        if (type === 'message_delta' || type === 'message_stop') {
          failed = reason === 'error';
          limited ||= reason === 'length';
        }
        terminal ||= type === 'message_stop';
      } else if (nativeGemini) {
        gemini.observePayload(nativeGemini, payload);
        for (const frame of gemini.parseJsonArrayPayload(payload)) {
          if (!isRecord(frame)) continue;
          failed ||= !!frame.error;
          limited ||= Array.isArray(frame.candidates)
            && frame.candidates.some((candidate) => normalizeStopReason(candidate?.finishReason) === 'length');
        }
      } else if (protocol === 'responses') {
        terminal ||= classification.isCompletedEvent || classification.isIncompleteEvent;
        limited ||= classification.maxOutputTokens;
      }
      return { ...classification, isFailureEvent: failed };
    },
  };
}

type PulledEventBatch<TEvent> = {
  events: TEvent[];
  rest: string;
};

type ProxyStreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
};

type ProxyStreamLifecycleInput<TEvent> = {
  reader: ProxyStreamReader | null | undefined;
  response: { end(): void };
  pullEvents(buffer: string): PulledEventBatch<TEvent>;
  handleEvent(event: TEvent): Promise<boolean | void> | boolean | void;
  onEof?: () => Promise<void> | void;
  hasConfirmedEnd?: () => boolean;
  onReadError?: (pending: string) => void;
};

export function createProxyStreamLifecycle<TEvent>(input: ProxyStreamLifecycleInput<TEvent>) {
  const flushBuffer = async (buffer: string): Promise<{ rest: string; stop: boolean }> => {
    const pulled = input.pullEvents(buffer);
    for (const event of pulled.events) {
      if (await input.handleEvent(event)) {
        return {
          rest: pulled.rest,
          stop: true,
        };
      }
    }

    return {
      rest: pulled.rest,
      stop: false,
    };
  };

  return {
    async run(): Promise<void> {
      const reader = input.reader;
      if (!reader) {
        try {
          await input.onEof?.();
        } finally {
          input.response.end();
        }
        return;
      }

      const decoder = new TextDecoder();
      let sseBuffer = '';
      let shouldStop = false;
      let completed = false;

      try {
        while (true) {
          let chunk;
          try {
            chunk = await reader.read();
          } catch (error) {
            // 终帧之后连接中断不推翻已确认的结果。未定界的尾帧不能反过来证明成功。
            if (input.hasConfirmedEnd?.()) {
              completed = true;
              sseBuffer = '';
              break;
            }
            input.onReadError?.(sseBuffer + decoder.decode());
            throw error;
          }
          const { done, value } = chunk;
          if (done) {
            completed = true;
            break;
          }
          if (!value) continue;

          sseBuffer += decoder.decode(value, { stream: true });
          const flushed = await flushBuffer(sseBuffer);
          sseBuffer = flushed.rest;
          if (!flushed.stop) continue;

          shouldStop = true;
          await reader.cancel().catch((error) => {
            console.warn('[proxy-stream] 取消上游读取失败', error);
          });
          break;
        }

        if (!shouldStop) {
          sseBuffer += decoder.decode();
          if (sseBuffer.trim().length > 0) {
            const flushed = await flushBuffer(`${sseBuffer}\n\n`);
            sseBuffer = flushed.rest;
            shouldStop = flushed.stop;
          }
        }

        if (!shouldStop) {
          await input.onEof?.();
        }
      } catch (error) {
        if (!completed && !shouldStop) {
          await reader.cancel().catch((cancelError) => {
            console.warn('[proxy-stream] 异常退出时取消上游读取失败', cancelError);
          });
        }
        throw error;
      } finally {
        reader.releaseLock();
        input.response.end();
      }
    },
  };
}
