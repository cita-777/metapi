export type ThinkTagParserState = {
  mode: 'start' | 'reasoning' | 'content';
  pending: string;
  leading: string;
};

type SplitText = { content: string; reasoning: string };

const OPEN_TAG = '<think>';
const CLOSE_TAG = '</think>';

export function createThinkTagParserState(): ThinkTagParserState {
  return { mode: 'start', pending: '', leading: '' };
}

// 仅兼容已知模型的短首行、独占一行的结束标签和紧随的空行。超过窗口或出现标记
// 就立即放行，之后绝不把已经交付的正文重新解释成推理。
function missingOpenIndex(text: string): number | 'pending' | undefined {
  const limit = 128;
  const boundary = text.slice(0, limit + 1).search(/[\r\n<>`~]/);
  if (boundary === -1) return text.length <= limit ? 'pending' : undefined;
  const newline = text[boundary] === '\r' ? '\r\n' : '\n';
  const delimiter = newline + CLOSE_TAG + newline + newline;
  const suffix = text.slice(boundary, boundary + delimiter.length).toLowerCase();
  if (suffix === delimiter) return boundary + newline.length;
  return delimiter.startsWith(suffix) ? 'pending' : undefined;
}

export function consumeThinkTaggedText(
  state: ThinkTagParserState,
  chunk: string,
  model = '',
): SplitText {
  if (!chunk || state.mode === 'content') return { content: chunk, reasoning: '' };
  let text = state.pending + chunk;
  state.pending = '';

  if (state.mode === 'start') {
    const trimmed = text.trimStart();
    // 开头空白仍属正文，等思考块结束再一起发出，避免先打开下游的正文块。
    state.leading += text.slice(0, text.length - trimmed.length);
    text = trimmed;
    const prefix = text.slice(0, OPEN_TAG.length).toLowerCase();
    if (prefix === OPEN_TAG) {
      state.mode = 'reasoning';
      text = text.slice(OPEN_TAG.length);
    } else if (OPEN_TAG.startsWith(prefix)) {
      state.pending = text;
      return { content: '', reasoning: '' };
    } else {
      const close = /(?:^|\/)minimax-m2\.7$/i.test(model) ? missingOpenIndex(text) : undefined;
      if (close === 'pending') {
        state.pending = text;
        return { content: '', reasoning: '' };
      }
      state.mode = 'content';
      const leading = state.leading;
      state.leading = '';
      return close === undefined
        ? { content: leading + text, reasoning: '' }
        : { content: leading + text.slice(close + CLOSE_TAG.length), reasoning: text.slice(0, close) };
    }
  }

  // 用原文下标切分。整段转小写可能改变非 ASCII 字符的长度。
  const close = text.search(/<\/think>/i);
  if (close !== -1) {
    state.mode = 'content';
    const content = state.leading + text.slice(close + CLOSE_TAG.length);
    state.leading = '';
    return { content, reasoning: text.slice(0, close) };
  }
  const last = text.lastIndexOf('<');
  if (last !== -1 && text.length - last < CLOSE_TAG.length && CLOSE_TAG.startsWith(text.slice(last).toLowerCase())) {
    state.pending = text.slice(last);
    text = text.slice(0, last);
  }
  return { content: '', reasoning: text };
}

export function flushThinkTaggedText(state: ThinkTagParserState): SplitText {
  const { mode, pending, leading } = state;
  state.pending = '';
  state.leading = '';
  return mode === 'reasoning'
    ? { content: leading, reasoning: pending }
    : { content: leading + pending, reasoning: '' };
}

export function flushThinkTagDelta(
  state: ThinkTagParserState,
  event: { contentDelta?: string; reasoningDelta?: string },
): boolean {
  const tail = flushThinkTaggedText(state);
  if (tail.content) event.contentDelta = (event.contentDelta ?? '') + tail.content;
  if (tail.reasoning) event.reasoningDelta = (event.reasoningDelta ?? '') + tail.reasoning;
  return !!(tail.content || tail.reasoning);
}

export function extractInlineThinkTags(text: string, model = ''): SplitText {
  const state = createThinkTagParserState();
  const consumed = consumeThinkTaggedText(state, text, model);
  const flushed = flushThinkTaggedText(state);
  return {
    content: consumed.content + flushed.content,
    reasoning: consumed.reasoning + flushed.reasoning,
  };
}
