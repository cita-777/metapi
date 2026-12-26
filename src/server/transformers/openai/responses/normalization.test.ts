import { describe, expect, it } from 'vitest';

import {
  normalizeResponsesInputForCompatibility,
  normalizeResponsesMessageContent,
  normalizeResponsesMessageItem,
} from './normalization.js';

it('preserves explicit empty assistant content after reasoning on the wire (issue #538)', () => {
  const input = normalizeResponsesInputForCompatibility([
    { role: 'user', content: 'Check the sample' },
    { type: 'reasoning', id: 'rs_test', encrypted_content: 'synthetic', summary: [] },
    { role: 'assistant', content: '' },
    { type: 'function_call', call_id: 'call_1', name: 'inspect_sample', arguments: '{}' },
    { type: 'function_call_output', call_id: 'call_1', output: 'ok' },
  ]);

  const sent = JSON.parse(JSON.stringify(input));
  expect(sent[2]).toEqual({ type: 'message', role: 'assistant', content: '' });
});

it.each(['user', 'developer', 'system', 'assistant'])('distinguishes empty and omitted %s content', (role) => {
  const message = { type: 'message', role };
  expect(normalizeResponsesMessageItem({ role, content: '' })).toStrictEqual({ ...message, content: '' });
  expect(normalizeResponsesMessageItem({ ...message, content: ' \t' })).toStrictEqual({ ...message, content: ' \t' });
  expect(normalizeResponsesMessageItem({ ...message, content: [] })).toStrictEqual({ ...message, content: [] });
  expect(normalizeResponsesMessageItem({ role })).toStrictEqual(message);
  expect(normalizeResponsesMessageItem(message)).toStrictEqual(message);
});

describe('responses input image normalization (issue #598)', () => {
  it('strips file_id when an input_image block also carries image_url', () => {
    const result = normalizeResponsesInputForCompatibility([
      {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'input_image',
            file_id: 'file_remote_abc',
            image_url: 'https://example.com/cat.png',
          },
        ],
      },
    ]) as Array<Record<string, unknown>>;

    const content = result[0].content as Array<Record<string, unknown>>;
    expect(content).toHaveLength(1);
    expect(content[0]).toEqual({
      type: 'input_image',
      image_url: 'https://example.com/cat.png',
    });
    expect(content[0]).not.toHaveProperty('file_id');
  });

  it('strips file_id when an image_url-typed block also carries image_url', () => {
    const result = normalizeResponsesInputForCompatibility([
      {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'image_url',
            file_id: 'file_remote_abc',
            image_url: 'https://example.com/cat.png',
          },
        ],
      },
    ]) as Array<Record<string, unknown>>;

    const content = result[0].content as Array<Record<string, unknown>>;
    expect(content).toHaveLength(1);
    expect(content[0]).toEqual({
      type: 'input_image',
      image_url: 'https://example.com/cat.png',
    });
    expect(content[0]).not.toHaveProperty('file_id');
  });

  it('drops the conflicting file_id while preserving other siblings', () => {
    const result = normalizeResponsesInputForCompatibility([
      {
        type: 'message',
        role: 'user',
        content: [
          {
            type: 'input_image',
            file_id: 'file_remote_abc',
            image_url: 'https://example.com/cat.png',
            detail: 'high',
          },
        ],
      },
    ]) as Array<Record<string, unknown>>;

    const content = result[0].content as Array<Record<string, unknown>>;
    expect(content[0]).toEqual({
      type: 'input_image',
      image_url: 'https://example.com/cat.png',
      detail: 'high',
    });
    expect(content[0]).not.toHaveProperty('file_id');
  });

  it('preserves an input_image identified by file_id alongside text', () => {
    expect(normalizeResponsesMessageContent([
      { type: 'input_text', text: 'Describe this image' },
      { type: 'input_image', file_id: 'file_remote_abc', image_url: null, detail: 'high' },
    ], 'user')).toEqual([
      { type: 'input_text', text: 'Describe this image' },
      { type: 'input_image', file_id: 'file_remote_abc', detail: 'high' },
    ]);
  });
});
