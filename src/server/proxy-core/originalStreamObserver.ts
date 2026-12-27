import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import { config } from '../config.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../services/proxyUsageParser.js';
import { isRecord, parseJsonSafe } from '../shared/values.js';
import { consumeAnthropicSseEvent } from '../transformers/anthropic/messages/streamBridge.js';
import { geminiGenerateContentStream as gemini } from '../transformers/gemini/generate-content/streamBridge.js';
import { applyOpenAiChatStreamEvent, createOpenAiChatAggregateState } from '../transformers/openai/chat/aggregator.js';
import { hasMeaningfulChatAggregateOutput, hasUpstreamCompletion } from '../transformers/openai/chat/proxyStream.js';
import { openAiChatStream } from '../transformers/openai/chat/streamBridge.js';
import { getResponsesStreamFailureMessage } from '../transformers/openai/responses/aggregator.js';
import { classifyResponsesStreamEvent, shouldFailEmptyResponsesCompletion } from '../transformers/openai/responses/proxyStream.js';
import { hasMeaningfulResponsesOutputItem } from '../transformers/openai/responses/streamBridge.js';
import {
  createClaudeDownstreamContext, createStreamTransformContext, pullSseEventsWithDone, type ParsedSseEvent,
} from '../transformers/shared/normalized.js';

// 与调试正文的默认上限一致，独立于可调的调试配置。只限制观察和提交前暂存，不限制转发。
export const ORIGINAL_EVENT_LIMIT = 256 * 1024;
const observationLimit = 'Usage observation stopped: upstream event exceeded limit';
const observationError = 'Usage observation stopped: invalid upstream stream event';

export class BoundedBytes {
  private buffer = Buffer.alloc(0);
  size = 0;

  append(chunk: Uint8Array) {
    const required = this.size + chunk.byteLength;
    if (required > ORIGINAL_EVENT_LIMIT) return false;
    if (required > this.buffer.length) {
      const next = Buffer.allocUnsafe(Math.min(ORIGINAL_EVENT_LIMIT, Math.max(1024, required, this.buffer.length * 2)));
      this.buffer.copy(next, 0, 0, this.size);
      this.buffer = next;
    }
    this.buffer.set(chunk, this.size);
    this.size = required;
    return true;
  }

  take() {
    const bytes = this.buffer.subarray(0, this.size);
    this.size = 0;
    return bytes;
  }
}

// 按 ASCII 分隔符定位完整事件，避免每读到一个字节就解码和扫描整段历史。
// JSON 数组只拆最外层，字符串、转义和嵌套值仍交给 JSON.parse 校验。
function createFrameReader(array: boolean, consume: (text: string, bytes: number) => void) {
  const pending = new BoundedBytes();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let newline = false;
  let depth = 0;
  let quoted = false;
  let escaped = false;
  let arrayEnded = false;
  let items = 0;
  const flush = () => {
    const bytes = pending.take();
    const text = decoder.decode(bytes);
    if (array && !text.trim() && !items && arrayEnded) return;
    consume(text, bytes.length);
    items++;
  };
  return {
    push(chunk: Uint8Array) {
      let start = 0;
      for (let i = 0; i < chunk.byteLength; i++) {
        const byte = chunk[i];
        if (!array) {
          if (byte === 13) continue;
          const boundary = newline && byte === 10;
          newline = byte === 10;
          if (!boundary) continue;
          newline = false;
          if (!pending.append(chunk.subarray(start, i + 1))) return false;
          flush();
          start = i + 1;
        } else if (arrayEnded || !depth) {
          if (byte !== 32 && byte !== 9 && byte !== 10 && byte !== 13) {
            if (arrayEnded || byte !== 91) throw new Error('Invalid JSON array');
            depth = 1;
          }
          start = i + 1;
        } else if (quoted) {
          if (escaped) escaped = false;
          else if (byte === 92) escaped = true;
          else if (byte === 34) quoted = false;
        } else if (depth === 1 && (byte === 44 || byte === 93)) {
          if (!pending.append(chunk.subarray(start, i))) return false;
          arrayEnded = byte === 93;
          flush();
          start = i + 1;
        } else if (byte === 34) quoted = true;
        else if (byte === 91 || byte === 123) depth++;
        else if (byte === 93 || byte === 125) depth--;
      }
      return pending.append(chunk.subarray(start));
    },
    finish() {
      if (pending.size) flush();
      if (array && !arrayEnded) throw new Error('Incomplete JSON array');
    },
  };
}

export function createOriginalStreamObserver(
  protocol: ConversationProtocol,
  array = false,
  onPayload?: (payload: unknown) => void,
) {
  let parsedUsage = parseProxyUsage(null);
  let upstreamUsagePresent = false;
  let completed = false;
  let output = false;
  let ready = false;
  let failure: string | undefined;
  let disabled: string | undefined;
  const geminiState = gemini.createStreamState();
  const messages: Parameters<typeof consumeAnthropicSseEvent>[1] = createStreamTransformContext('');
  const downstream = createClaudeDownstreamContext();
  let openToolBytes = 0;

  const observeEvent = (event: ParsedSseEvent, bytes: number) => {
    if (event.data === '[DONE]' && event.event !== 'error') {
      if (protocol === 'chat') completed = true;
      return;
    }
    // 原生工具输入可能分成很多小帧。在转换器追加分片前检查尚未关闭的工具总量。
    if (openToolBytes + bytes > ORIGINAL_EVENT_LIMIT) {
      disabled = observationLimit;
      return;
    }
    const native = protocol === 'messages' ? consumeAnthropicSseEvent(event, messages, downstream, '') : null;
    const payload = native ? native.parsedPayload : parseJsonSafe<unknown>(event.data);
    const terminal = classifyResponsesStreamEvent(event, payload);
    const failed = terminal.isFailureEvent || (isRecord(payload) && !!payload.error);
    if (failed) failure ??= getResponsesStreamFailureMessage(payload);
    if (!isRecord(payload)) return;
    // 未知扩展、工具参数和引用中同名的数字不属于计量。
    const type = event.event || payload.type;
    const metered = failed || (protocol === 'responses'
      ? terminal.isCompletedEvent || terminal.isIncompleteEvent
      : protocol === 'messages'
        ? type === 'message_start' || type === 'message_delta' || type === 'message_stop'
        : !type || type === 'message' || Array.isArray(payload.choices));
    const envelope = protocol === 'messages' ? payload.message : protocol === 'responses' ? payload.response : null;
    const usage = isRecord(envelope) ? envelope.usage ?? payload.usage : payload.usage;
    if (metered && hasProxyUsagePayload(usage)) {
      parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(usage));
      upstreamUsagePresent = true;
    }
    onPayload?.(payload);
    if (protocol === 'messages') {
      openToolBytes = messages.nativeBlocks?.size ? openToolBytes + bytes : 0;
      if (native?.done && !downstream.doneSent) failure ??= 'Incomplete upstream tool input';
      completed ||= downstream.doneSent;
      ready ||= !!native?.handled;
    } else if (protocol === 'responses') {
      output ||= hasMeaningfulResponsesOutputItem(payload.item)
        || (typeof payload.delta === 'string' && !!payload.delta.trim());
      if (terminal.isCompletedEvent && shouldFailEmptyResponsesCompletion({ payload, hasOutput: output, usage: parsedUsage })) {
        failure ??= 'Upstream returned empty content';
      }
      completed ||= terminal.isCompletedEvent || terminal.isIncompleteEvent;
      ready = true;
    } else {
      // 每帧独立判断是否已有输出，不在聚合器中累积回答或工具参数。
      const normalized = openAiChatStream.normalizeEvent(payload, openAiChatStream.createContext(''), '', true);
      if (normalized.finishReason === 'error') failure ??= getResponsesStreamFailureMessage(payload);
      output ||= hasMeaningfulChatAggregateOutput(applyOpenAiChatStreamEvent(createOpenAiChatAggregateState(), normalized));
      completed ||= Array.isArray(payload.choices) && hasUpstreamCompletion(payload, event.event);
      ready ||= output;
    }
  };

  const frames = createFrameReader(array, (text, bytes) => {
    if (disabled) return;
    if (protocol === 'gemini') {
      if (array) gemini.serializeUpstreamJsonPayload(geminiState, JSON.parse(text), true);
      else gemini.consumeUpstreamSseBuffer(geminiState, text, undefined, true);
      parsedUsage = parseProxyUsage(geminiState);
      upstreamUsagePresent = hasProxyUsagePayload(geminiState);
      if (geminiState.completion.candidates.size > 1024) {
        geminiState.completion.candidates.clear();
        disabled = observationLimit;
      }
      ready = true;
      return;
    }
    for (const event of pullSseEventsWithDone(text + '\n\n').events) observeEvent(event, bytes);
  });

  return {
    get ready() { return ready || !!disabled || !!failure; },
    push(bytes: Uint8Array) {
      if (disabled) return;
      try {
        if (!frames.push(bytes)) disabled = observationLimit;
      } catch {
        disabled = observationError;
      }
    },
    finish() {
      try {
        if (!disabled) frames.finish();
        if (protocol === 'gemini') failure ??= gemini.getStreamFailure(geminiState);
        else if (protocol === 'chat' && !output && config.proxyEmptyContentFailEnabled && !failure && !disabled) {
          return { parsedUsage, upstreamUsagePresent, failure: 'Upstream returned empty content', observationStopped: false, empty: true };
        } else if (!completed) {
          const expected = protocol === 'responses' ? 'response.completed'
            : protocol === 'messages' ? 'message_stop' : 'finish_reason or [DONE]';
          failure ??= 'upstream stream closed before ' + expected;
        }
      } catch {
        disabled = observationError;
      }
      return { parsedUsage, upstreamUsagePresent, failure: disabled ?? failure, observationStopped: !!disabled, empty: false };
    },
  };
}
