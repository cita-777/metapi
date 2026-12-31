import { createSseBoundaryScanner, parseSseBlock } from '../transformers/shared/streamEvents.js';
import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import { config } from '../config.js';
import { captureGeminiUsage, hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../services/proxyUsageParser.js';
import { isRecord, parseJsonSafe } from '../shared/values.js';
import { consumeAnthropicSseEvent } from '../transformers/anthropic/messages/streamBridge.js';
import { geminiGenerateContentStream as gemini } from '../transformers/gemini/generate-content/streamBridge.js';
import { applyOpenAiChatStreamEvent, createOpenAiChatAggregateState, hasMeaningfulChatAggregateOutput } from '../transformers/openai/chat/aggregator.js';
import { openAiChatStream } from '../transformers/openai/chat/streamBridge.js';
import { getResponsesStreamFailureMessage } from '../transformers/openai/responses/aggregator.js';
import { hasMeaningfulResponsesOutputItem, isEmptyResponsesCompletion } from '../transformers/openai/responses/streamBridge.js';
import { classifyResponsesStreamEvent } from '../transformers/shared/protocolLifecycle.js';
import {
  createClaudeDownstreamContext, createStreamTransformContext, normalizeStopReason, type ParsedSseEvent,
} from '../transformers/shared/normalized.js';

// 暂存只为首段重试。观察单个事件另留出完整工具回显和内嵌图片的空间，均不限制实际转发。
export const ORIGINAL_PREFIX_LIMIT = 256 * 1024;
export const ORIGINAL_EVENT_LIMIT = 32 * 1024 * 1024;
const observationLimit = '单帧超过观察上限';
const observationError = '流式观察异常';

export class BoundedBytes {
  private buffer = Buffer.alloc(0);
  size = 0;

  constructor(private readonly limit = ORIGINAL_PREFIX_LIMIT) {}

  append(chunk: Uint8Array) {
    const required = this.size + chunk.byteLength;
    if (required > this.limit) return false;
    if (required > this.buffer.length) {
      const next = Buffer.allocUnsafe(Math.min(this.limit, Math.max(1024, required, this.buffer.length * 2)));
      this.buffer.copy(next, 0, 0, this.size);
      this.buffer = next;
    }
    this.buffer.set(chunk, this.size);
    this.size = required;
    return true;
  }

  text() {
    return this.buffer.toString('utf8', 0, this.size);
  }

  take() {
    const bytes = this.buffer.subarray(0, this.size);
    this.size = 0;
    // 大帧消费或丢弃后及时解除引用，普通小帧复用已有缓冲区。
    if (this.buffer.length > ORIGINAL_PREFIX_LIMIT) this.buffer = Buffer.alloc(0);
    return bytes;
  }
}

// 按 ASCII 分隔符定位完整事件，避免每读到一个字节就解码和扫描整段历史。
// JSON 数组只拆最外层，字符串、转义和嵌套值仍交给 JSON.parse 校验。
function createFrameReader(array: boolean, consume: (text: string, interruptedTail: boolean) => void, onSkip: () => void) {
  const pending = new BoundedBytes(ORIGINAL_EVENT_LIMIT);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let skipping = false;
  const scanSse = createSseBoundaryScanner();
  let depth = 0;
  let quoted = false;
  let trailingEscape = false;
  let arrayEnded = false;
  let items = 0;

  const append = (bytes: Uint8Array) => {
    if (skipping || !bytes.length || pending.append(bytes)) return;
    pending.take();
    skipping = true;
    onSkip();
  };
  const flush = (interruptedTail = false) => {
    if (!skipping) {
      const text = decoder.decode(pending.take());
      if (array && !text.trim() && !items && arrayEnded) return;
      consume(text, interruptedTail);
    }
    skipping = false;
    items++;
  };

  // 即使丢弃超大帧，也继续扫描原始字节，避免截断下一帧。
  const pushSse = (chunk: Uint8Array) => {
    let start = 0;
    scanSse(chunk, (end) => {
      append(chunk.subarray(start, end));
      flush();
      start = end;
    });
    append(chunk.subarray(start));
  };
  const pushArray = (chunk: Uint8Array) => {
    let start = 0;
    for (let i = 0; i < chunk.byteLength; i++) {
      const byte = chunk[i];
      if (arrayEnded || !depth) {
        if (byte !== 32 && byte !== 9 && byte !== 10 && byte !== 13) {
          if (arrayEnded || byte !== 91) throw new SyntaxError('Invalid JSON array');
          depth = 1;
        }
        start = i + 1;
      } else if (quoted) {
        // 图片等大字符串直接定位下一个引号。只回查紧邻它的反斜杠，跨块时延续奇偶性。
        const quote = chunk.indexOf(34, i);
        const end = quote < 0 ? chunk.length : quote;
        let startOfSlashes = end;
        while (startOfSlashes > i && chunk[startOfSlashes - 1] === 92) startOfSlashes--;
        const escaped = ((end - startOfSlashes) % 2 === 1) !== (startOfSlashes === i && trailingEscape);
        if (quote < 0) {
          trailingEscape = escaped;
          break;
        }
        quoted = escaped;
        trailingEscape = false;
        i = quote;
      } else if (depth === 1 && (byte === 44 || byte === 93)) {
        append(chunk.subarray(start, i));
        arrayEnded = byte === 93;
        flush();
        start = i + 1;
      } else if (byte === 34) quoted = true;
      else if (byte === 91 || byte === 123) depth++;
      else if (byte === 93 || byte === 125) depth--;
    }
    append(chunk.subarray(start));
  };
  return {
    push: array ? pushArray : pushSse,
    finish(interrupted: boolean) {
      if (pending.size) flush(interrupted);
      if (array && !arrayEnded) throw new SyntaxError('Incomplete JSON array');
    },
  };
}

export function createOriginalStreamObserver(
  protocol: ConversationProtocol,
  array = false,
  onPayload?: (payload: unknown, failed?: boolean) => void,
  expectedChoices = 1,
) {
  let parsedUsage = parseProxyUsage(null);
  let upstreamUsagePresent = false;
  let completed = false;
  let output = false;
  let ready = false;
  let failure: string | undefined;
  let gap: string | undefined;
  let disabled = false;
  let chat = protocol === 'chat' ? openAiChatStream.createContext('') : undefined;
  let chatChoices = protocol === 'chat' ? new Map<number, boolean>() : undefined;
  let chatDone = false;
  let pendingChatText = false;
  const geminiState = gemini.createStreamState();
  const messages: Parameters<typeof consumeAnthropicSseEvent>[1] = createStreamTransformContext('');
  const downstream = createClaudeDownstreamContext();

  // 原生工具若省略 content_block_stop，转换器须在 message_stop 时用 JSON.parse
  // 区分完整对象和残缺输入。只保存开放块的 partial_json 内容，所有工具共用一份额度。
  let inputBytes = 0;
  messages.observeNativeInput = () => {
    let input: BoundedBytes | undefined = new BoundedBytes(ORIGINAL_EVENT_LIMIT);
    const release = () => {
      inputBytes -= input?.size ?? 0;
      input = undefined;
    };
    return {
      append(part) {
        if (!input || !part) return;
        const bytes = Buffer.byteLength(part);
        if (inputBytes + bytes > ORIGINAL_EVENT_LIMIT) return release();
        input.append(Buffer.from(part));
        inputBytes += bytes;
      },
      read() {
        if (!input) {
          gap ??= '未闭合工具参数超过观察上限';
          return;
        }
        return input.text();
      },
      release,
    };
  };

  const observeEvent = (event: ParsedSseEvent, interruptedTail: boolean) => {
    if (event.data === '[DONE]' && event.event !== 'error') {
      if (protocol === 'chat' && !interruptedTail) chatDone = true;
      return;
    }
    const native = protocol === 'messages' && !interruptedTail ? consumeAnthropicSseEvent(event, messages, downstream) : null;
    const payload = native ? native.parsedPayload : parseJsonSafe<unknown>(event.data);
    const terminal = classifyResponsesStreamEvent(event, payload);
    const failed = terminal.isFailureEvent || (isRecord(payload) && !!payload.error);
    if (failed && !interruptedTail) failure ??= getResponsesStreamFailureMessage(payload);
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
    // 异常断开时，未定界的尾帧只能补充用量，不能确认结束或更新续接状态。
    if (interruptedTail) return;
    if (protocol === 'responses' && terminal.isCompletedEvent && isRecord(envelope)
      && envelope.status !== undefined && envelope.status !== 'completed') {
      ready = true;
      return;
    }
    // SSE 可能只在事件名里标明失败，续接判断也需要这个信息。
    const value = protocol === 'responses' && !payload.type && event.event ? { ...payload, type: event.event } : payload;
    if (protocol !== 'chat') {
      if (failed) onPayload?.(value, true);
      else onPayload?.(value);
    }
    if (protocol === 'messages') {
      if (messages.nativeBlocks && messages.nativeBlocks.size > 1024) {
        for (const block of messages.nativeBlocks.values()) block.observedInput?.release();
        messages.nativeBlocks.clear();
        gap ??= '未闭合工具数量超过观察上限';
      }
      if (native?.done && !downstream.doneSent && !gap) failure ??= 'Incomplete upstream tool input';
      completed ||= downstream.doneSent;
      ready ||= !!native?.handled;
    } else if (protocol === 'responses') {
      output ||= hasMeaningfulResponsesOutputItem(payload.item)
        || (typeof payload.delta === 'string' && !!payload.delta.trim());
      if (
        !gap && terminal.isCompletedEvent && config.proxyEmptyContentFailEnabled
        && isEmptyResponsesCompletion({
          response: payload.response,
          hasOutput: output,
          completionTokens: parsedUsage.completionTokens,
        })
      ) {
        failure ??= 'Upstream returned empty content';
      }
      completed ||= terminal.isCompletedEvent || terminal.isIncompleteEvent;
      ready = true;
    } else if (chatChoices) {
      // 首段内按 choice 跨帧识别标签。聚合器只看当前帧，不累积回答或工具参数。
      const choices = Array.isArray(payload.choices);
      const context = choices && chat ? chat : openAiChatStream.createContext('');
      const normalized = openAiChatStream.normalizeEvent(payload, context, '', true);
      if (normalized.finishReason === 'error' || payload.status === 'failed' || (isRecord(payload.response) && payload.response.error)) {
        failure ??= getResponsesStreamFailureMessage(payload);
      }
      for (const choice of normalized.choiceEvents ?? []) {
        if (!chatChoices.has(choice.index) && chatChoices.size >= 1024) {
          gap ??= '候选数量超过观察上限';
          chatChoices = undefined;
          chat = undefined;
          return;
        }
        const reason = normalizeStopReason(choice.source?.finish_reason);
        if (reason === 'error') failure ??= getResponsesStreamFailureMessage(payload);
        chatChoices.set(choice.index, !!chatChoices.get(choice.index) || (reason !== null && reason !== 'error'));
      }
      output ||= hasMeaningfulChatAggregateOutput(applyOpenAiChatStreamEvent(createOpenAiChatAggregateState(), normalized));
      if (output) chat = undefined;
      if (chat && choices) {
        pendingChatText = false;
        for (const [, parser] of openAiChatStream.choiceParsers(chat)) {
          // 前导空白最终总会交还。原样流已保留原文，观察时只需记住它存在。
          if (parser.leading) parser.leading = ' ';
          pendingChatText ||= !!(parser.leading || parser.pending);
        }
      }
      // Chat 还可能只在某个候选的 finish_reason 里报告失败。判断完全部候选再通知测试台。
      if (failure) onPayload?.(payload, true);
      else onPayload?.(payload);
      ready ||= output;
    }
  };

  const frames = createFrameReader(array, (text, interruptedTail) => {
    if (disabled) return;
    if (protocol === 'gemini') {
      const state = interruptedTail ? { usage: geminiState.usage } : geminiState;
      if (array) {
        const payload = gemini.serializeUpstreamJsonPayload(state, JSON.parse(text), true);
        if (!interruptedTail && !geminiState.completion.error) onPayload?.(payload);
      } else {
        const { events } = gemini.consumeUpstreamSseBuffer(state, text, undefined, true);
        if (onPayload && !interruptedTail && !geminiState.completion.error) {
          for (const event of events) onPayload(event);
        }
      }
      ({ parsedUsage, upstreamUsagePresent } = captureGeminiUsage(geminiState.usage));
      if (geminiState.completion.candidates.size > 1024) {
        geminiState.completion.candidates.clear();
        gap = '候选数量超过观察上限';
        disabled = true;
      }
      ready = true;
      return;
    }
    const { event, data } = parseSseBlock(text);
    if (data !== undefined) observeEvent({ event, data }, interruptedTail);
  }, () => { gap ??= observationLimit; });

  const stop = (error: unknown) => {
    disabled = true;
    if (array && error instanceof SyntaxError) failure ??= 'Invalid upstream JSON array';
    else gap = observationError;
  };

  return {
    get ready() { return ready || !!gap || !!failure; },
    // 原样转发不依赖观察结果。只消费解析事件的调用方还必须确认没有跳帧。
    get hasGap() { return gap !== undefined; },
    push(bytes: Uint8Array) {
      if (disabled) return;
      try {
        frames.push(bytes);
      } catch (error) {
        stop(error);
      }
    },
    finish({ interrupted = false } = {}) {
      try {
        if (!disabled) frames.finish(interrupted);
      } catch (error) {
        stop(error);
      }

      // 只有 [DONE] 或 EOF 时，半截标签仍是有效输出。这里只判断有无文字，不向原始字节流补帧。
      const empty = protocol === 'chat' && !output && !pendingChatText && config.proxyEmptyContentFailEnabled && !failure && !gap;
      if (chatChoices) {
        completed = chatChoices.size >= expectedChoices && [...chatChoices.values()].every(Boolean);
        // 只有单候选可以单靠 [DONE] 收尾。多候选必须逐个确认。
        if (expectedChoices === 1 && chatDone && chatChoices.size <= 1) {
          if (!chatChoices.size) completed = true;
          else if (!interrupted && !completed && !empty) gap ??= '仍有候选缺少 finish_reason';
        }
      }
      if (protocol === 'gemini') {
        const reason = gemini.getStreamFailure(geminiState);
        completed = !reason && !disabled;
        // 跳帧可能恰好错过结束信息。上游明确报告的错误仍优先。
        if (!gap || geminiState.completion.error || geminiState.completion.malformed) failure ??= reason;
      } else if (empty) {
        failure = 'Upstream returned empty content';
      } else if (!completed && !gap) {
        const expected = protocol === 'responses' ? 'response.completed'
          : protocol === 'messages' ? 'message_stop' : 'finish_reason or [DONE]';
        failure ??= 'upstream stream closed before ' + expected;
      }
      return {
        parsedUsage, upstreamUsagePresent, failure, empty,
        confirmed: completed && !failure,
        unconfirmed: !completed && !failure ? gap : undefined,
      };
    },
  };
}
