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

export function consumeThinkTaggedText(state: ThinkTagParserState, chunk: string): SplitText {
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
      state.mode = 'content';
      const content = state.leading + text;
      state.leading = '';
      return { content, reasoning: '' };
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

export function extractInlineThinkTags(text: string): SplitText {
  const state = createThinkTagParserState();
  const consumed = consumeThinkTaggedText(state, text);
  const flushed = flushThinkTaggedText(state);
  return {
    content: consumed.content + flushed.content,
    reasoning: consumed.reasoning + flushed.reasoning,
  };
}
