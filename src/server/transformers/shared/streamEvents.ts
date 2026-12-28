export function buildClaudeMessageId(sourceId: string): string {
  if (sourceId.startsWith('msg_')) return sourceId;
  const sanitized = sourceId.replace(/[^A-Za-z0-9_-]/g, '_');
  return `msg_${sanitized || Date.now()}`;
}

export function ensureClaudeStartEvents(
  streamContext: { id: string; model: string },
  context: { messageStarted: boolean; usage?: Record<string, unknown> },
): string[] {
  if (context.messageStarted) return [];
  context.messageStarted = true;
  return [
    serializeSse('message_start', {
      type: 'message_start',
      message: {
        id: buildClaudeMessageId(streamContext.id),
        type: 'message',
        role: 'assistant',
        model: streamContext.model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: context.usage ?? {
          input_tokens: 0,
          output_tokens: 0,
        },
      },
    }),
  ];
}

export function serializeSse(event: string, data: unknown): string {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  if (event) {
    return `event: ${event}\ndata: ${payload}\n\n`;
  }
  return `data: ${payload}\n\n`;
}

export type ParsedSseEvent = { event: string; data: string };

// CR 本身就能结束一行，不能等待下一块才交付终帧。紧跟的 LF 只属于这个 CR。
// 旁路观察跨块保留状态，字符串拉帧则从上一帧末尾开始重读未完成的原文。
export function createSseBoundaryScanner() {
  let empty = true;
  let afterCr = false;
  return (input: string | Uint8Array, boundary: (end: number) => void) => {
    if (!input.length) return;
    // 两种行尾各自只向前搜索一次，旁路观察大块工具参数或图片时不逐字节遍历。
    const find = (code: number, from: number) => {
      const pos = typeof input === 'string'
        ? input.indexOf(String.fromCharCode(code), from) : input.indexOf(code, from);
      return pos < 0 ? Infinity : pos;
    };
    let cr = find(13, 0);
    let lf = find(10, 0);
    let start = 0;
    if (afterCr && lf === 0) {
      start = 1;
      lf = find(10, start);
    }
    afterCr = false;
    while (cr < input.length || lf < input.length) {
      const pos = Math.min(cr, lf);
      const end = pos + (lf === cr + 1 ? 2 : 1);
      afterCr = cr === input.length - 1 && pos === cr;
      if (empty && start === pos) boundary(end);
      empty = true;
      if (cr < end) cr = find(13, end);
      if (lf < end) lf = find(10, end);
      start = end;
    }
    if (start < input.length) empty = false;
  };
}

export function parseSseBlock(raw: string) {
  let event = '';
  const data: string[] = [];
  for (const line of raw.split(/\r\n|[\r\n]/)) {
    if (line.startsWith('event:')) event = line.slice(6).trim();
    if (line.startsWith('data:')) data.push(line.slice(5).trimStart());
  }
  return { event, data: data.length ? data.join('\n').trim() : undefined };
}

export function readSseBlocks(
  buffer: string, consume: (raw: string, event: string, data?: string) => void, eof = false,
): string {
  let start = 0;
  const emit = (end: number) => {
    const raw = buffer.slice(start, end);
    start = end;
    const { event, data } = parseSseBlock(raw);
    consume(raw, event, data);
  };
  createSseBoundaryScanner()(buffer, emit);
  if (eof && start < buffer.length) emit(buffer.length);
  return buffer.slice(start);
}

export function pullSseEventsWithDone(buffer: string, eof = false): { events: ParsedSseEvent[]; rest: string } {
  const events: ParsedSseEvent[] = [];
  const rest = readSseBlocks(buffer, (_, event, data) => {
    if (data !== undefined) events.push({ event, data });
  }, eof);
  return { events, rest };
}
