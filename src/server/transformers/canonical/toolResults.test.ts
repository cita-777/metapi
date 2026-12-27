import { expect, it } from 'vitest';
import { readChatToolResult, toChatToolResult } from './toolResults.js';

const image = { type: 'image_url', image_url: { url: 'data:image/png;base64,AA==' } };

it('单个内容块和含有业务 type 的 JSON 工具结果分别保留', () => {
  const result = { type: 'directory', entries: ['a'] };
  expect(readChatToolResult('a', result)).toEqual({ type: 'tool_result', toolCallId: 'a', resultJson: result });
  expect(readChatToolResult('a', image)).toEqual({ type: 'tool_result', toolCallId: 'a', resultContent: [image] });
});

it('只恢复代理生成的错误状态，序列化后的相同文本不携带状态', () => {
  const part = { type: 'tool_result' as const, toolCallId: 'a', resultContent: [image] };
  const content = toChatToolResult({ ...part, isError: true });
  expect(readChatToolResult('a', content)).toEqual({ ...part, isError: true });
  const wire = JSON.parse(JSON.stringify(content));
  expect(wire).toEqual([{ type: 'text', text: '[tool_result is_error=true]\n' }, image]);
  expect(readChatToolResult('a', wire)).toEqual({ ...part, resultContent: wire });
});
