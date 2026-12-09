import { describe, expect, it } from 'vitest';
import { extractTextAndReasoning } from './messageText.js';

describe('协议消息中的文本与推理', () => {
  it('按原协议选择 thinking、text、reasoning 和 Gemini thought 字段', () => {
    const content = [
      { type: 'thinking', thinking: 'a', text: 'b' },
      { type: 'thinking_delta', text: 'c' },
      { thought: true, text: 'd' },
      { type: 'reasoning', reasoning: 'e' },
    ];
    expect(extractTextAndReasoning(content)).toEqual({ content: '', reasoning: 'acd' });
    expect(extractTextAndReasoning(content, 'openai-chat')).toEqual({ content: 'cd', reasoning: 'be' });
  });

  it('保留对象内 parts、content 和直接推理字段的优先级', () => {
    const message = { parts: ['from parts'], content: 'from content', thinking: 't', reasoning: 'r' };
    expect(extractTextAndReasoning(message)).toEqual({ content: 'from parts', reasoning: '' });
    expect(extractTextAndReasoning(message, 'openai-chat')).toEqual({ content: 'from content', reasoning: 'r' });
  });
});
