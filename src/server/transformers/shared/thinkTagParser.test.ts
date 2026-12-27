import { describe, expect, it } from 'vitest';
import {
  consumeThinkTaggedText, createThinkTagParserState, extractInlineThinkTags, flushThinkTaggedText,
} from './thinkTagParser.js';

const missingOpen = '计划\n</ThInK>\n\n回答';

describe('思考标签', () => {
  it.each([
    ['<ThInK>推理</THINK>回答', '回答', '推理'],
    [' \n<think>计划</think>答案', ' \n答案', '计划'],
    ['<think>İ🙂</THINK>İ🙂', 'İ🙂', 'İ🙂'],
    ['<think>甲</think><think>乙</think>', '<think>乙</think>', '甲'],
    ['<think>甲<think>乙</think>丙</think>', '丙</think>', '甲<think>乙'],
    ['正文 `<think>` 和 </think>', '正文 `<think>` 和 </think>', ''],
    ['<thi<think>保留', '<thi<think>保留', ''],
    ['<th', '<th', ''],
    ['前缀<th', '前缀<th', ''],
    ['<think>未完</THI', '', '未完</THI'],
    [missingOpen, missingOpen, ''],
  ])('整段、逐字符和每一个切分点都保留原文 %#', (text, content, reasoning) => {
    const expected = { content, reasoning };
    const parse = (parts: string[]) => {
      const state = createThinkTagParserState();
      const result = parts.map((part) => consumeThinkTaggedText(state, part));
      result.push(flushThinkTaggedText(state), flushThinkTaggedText(state));
      return {
        content: result.map((item) => item.content).join(''),
        reasoning: result.map((item) => item.reasoning).join(''),
      };
    };
    expect(extractInlineThinkTags(text)).toEqual(expected);
    expect(parse(text.split(''))).toEqual(expected);
    for (let i = 0; i <= text.length; i++) {
      expect(parse([text.slice(0, i), text.slice(i)]), '切分点 ' + i).toEqual(expected);
    }
  });

  it('首帧是普通正文时立即交付', () => {
    const state = createThinkTagParserState();
    expect(consumeThinkTaggedText(state, '马上回答').content).toBe('马上回答');
  });
});
