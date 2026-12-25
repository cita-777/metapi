import { expect, it } from 'vitest';
import { isConversationModel } from './conversationModel.js';

it.each([
  ['gpt-4o', true],
  ['claude-opus-4', true],
  ['deepseek/deepseek-r1', true],
  // 名称里恰好包含这些字母，但不是单独的一段。
  ['embeddinghub-chat', true],
  ['ttsx-chat', true],
  ['text-embedding-3-large', false],
  ['BAAI/embedding', false],
  ['jina-rerank-v2', false],
  ['omni-moderation-latest', false],
  ['whisper-1', false],
  ['gpt-4o-mini-tts', false],
  ['gpt-4o-transcribe', false],
  ['DALL-E-3', false],
  ['google/imagen-4', false],
  ['veo-3', false],
  ['cogvideo', false],
  ['__internal', false],
  ['  ', false],
])('%s 能否对话：%s', (name, expected) => {
  expect(isConversationModel(name)).toBe(expected);
});
