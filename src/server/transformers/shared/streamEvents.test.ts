import { describe, expect, it } from 'vitest';
import { pullSseEventsWithDone } from './normalized.js';
import { geminiGenerateContentStream } from '../gemini/generate-content/streamBridge.js';

describe.each(['\n', '\r\n', '\r', '\n\r\r\n'])('SSE 分隔符 %j', (ending) => {
  it('拆开 CRLF 和 UTF-8 后，空行、注释和多行 data 仍按原边界交付', () => {
    const lines = [': hello', '', '', 'event: token', 'data: {"word":', 'data: "雪"}', '', 'data: {"n":2}', '', 'data: [DONE]', '', ''];
    const source = lines.join(ending.length > 2 ? '\n' : ending);
    const input = ending.length > 2 ? source.replaceAll('\n\n', ending) : source;
    const decoder = new TextDecoder();
    const events = [];
    let rest = '';
    for (const byte of new TextEncoder().encode(input)) {
      const result = pullSseEventsWithDone(rest + decoder.decode(Uint8Array.of(byte), { stream: true }));
      rest = result.rest;
      events.push(...result.events);
    }
    expect(events).toEqual([
      { event: 'token', data: '{"word":\n"雪"}' }, { event: '', data: '{"n":2}' }, { event: '', data: '[DONE]' },
    ]);
    expect(rest.trim()).toBe('');
    const native = geminiGenerateContentStream.parseSsePayloads(input);
    expect(native.events).toEqual([{ word: '雪' }, { n: 2 }]);
    expect(native.lines.join('') + native.rest).toBe(input);
  });
});
