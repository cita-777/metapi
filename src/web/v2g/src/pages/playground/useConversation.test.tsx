// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, createElement, StrictMode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  buildConversationEnvelope,
  decodeConversationEvent,
  useConversation,
  type ConversationOptions,
} from './useConversation';
const mocks = vi.hoisted(() => ({ stream: vi.fn(), buffered: vi.fn(), invalidate: vi.fn() }));
vi.mock('../../../../api', () => ({
  api: { playground: { stream: mocks.stream, run: mocks.buffered } },
}));
vi.mock('../../../../authSession', () => ({
  getAuthSession: () => ({ token: 'test' }),
  isCurrentAuthSession: () => true,
}));
vi.mock('@/app/domainResources', () => ({ invalidateDomains: mocks.invalidate }));
let root: Root;
let controller: ReturnType<typeof useConversation>;
const options: ConversationOptions = {
  model: 'actual-model',
  system: 'be precise',
  temperature: 0.3,
  topP: 0.8,
  maxTokens: 123,
  protocol: 'openai',
  stream: true,
  downstreamKeyId: 9,
};
function Harness() {
  controller = useConversation();
  return null;
}
beforeEach(() => {
  vi.clearAllMocks();
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  root = createRoot(document.createElement('div'));
  act(() => root.render(createElement(StrictMode, null, createElement(Harness))));
});
afterEach(() => act(() => root.unmount()));
it('sends actual system parameters and all previous turns, preserving upstream usage', async () => {
  mocks.stream.mockImplementation(async (_envelope, { onEvent }) => {
    onEvent({ choices: [{ delta: { content: 'real answer' } }] });
    onEvent({ usage: { prompt_tokens: 12, completion_tokens: 3, total_tokens: 15 } });
  });
  await act(() => controller.start(options, 'first'));
  expect(controller.messages.map((message) => message.text)).toEqual(['first', 'real answer']);
  expect(controller.usage).toEqual({ input: 12, output: 3, total: 15 });
  await act(() => controller.start(options, 'second'));
  expect(mocks.stream.mock.calls[1]?.[0]).toMatchObject({
    downstreamKeyId: 9,
    jsonBody: {
      temperature: 0.3,
      top_p: 0.8,
      max_tokens: 123,
      messages: [
        { role: 'system', content: 'be precise' },
        { role: 'user', content: 'first' },
        { role: 'assistant', content: 'real answer' },
        { role: 'user', content: 'second' },
      ],
    },
  });
  expect(mocks.invalidate).toHaveBeenCalledTimes(2);
});
it('cancels without generating a log and retains text already received', async () => {
  mocks.stream.mockImplementation(
    (_envelope, { onEvent, signal }) =>
      new Promise<void>((resolve, reject) => {
        onEvent({ choices: [{ delta: { content: 'partial' } }] });
        signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), {
          once: true,
        });
      }),
  );
  let done: Promise<void>;
  act(() => {
    done = controller.start(options, 'hello');
  });
  await act(async () => {
    controller.stop();
    await done;
  });
  expect(controller.messages[1]).toMatchObject({ text: 'partial', status: 'stopped' });
  expect(controller.error).toBe('');
  expect(controller.running).toBe(false);
  expect(controller.usage).toBeNull();
});
it('retry replaces the failed turn and clear prevents a late response from reappearing', async () => {
  mocks.stream.mockRejectedValueOnce(new Error('upstream 503'));
  await act(() => controller.start(options, 'hello'));
  expect(controller.error).toContain('503');
  mocks.stream.mockResolvedValue(undefined);
  await act(() => controller.start(options, 'hello', true));
  expect(controller.messages.filter((message) => message.role === 'user')).toHaveLength(1);
  let emit: (value: unknown) => void = () => undefined;
  let finish: () => void = () => undefined;
  mocks.stream.mockImplementation((_envelope, { onEvent }) => {
    emit = onEvent;
    return new Promise<void>((resolve) => {
      finish = resolve;
    });
  });
  let done: Promise<void>;
  act(() => {
    done = controller.start(options, 'later');
    controller.clear();
  });
  await act(async () => {
    emit({ choices: [{ delta: { content: 'late' } }] });
    finish();
    await done;
  });
  expect(controller.messages).toEqual([]);
});
it('encodes Anthropic and Gemini natively and keeps missing usage unknown', () => {
  const messages = [{ id: '1', role: 'user' as const, text: 'hi' }];
  expect(
    buildConversationEnvelope({ ...options, protocol: 'claude' }, messages).jsonBody,
  ).toMatchObject({
    system: 'be precise',
    messages: [{ role: 'user', content: [{ type: 'text', text: 'hi' }] }],
    max_tokens: 123,
  });
  expect(buildConversationEnvelope({ ...options, protocol: 'gemini' }, messages)).toMatchObject({
    path: '/v1beta/models/actual-model:streamGenerateContent?alt=sse',
    jsonBody: {
      generationConfig: { maxOutputTokens: 123 },
      systemInstruction: { parts: [{ text: 'be precise' }] },
    },
  });
  expect(decodeConversationEvent({ delta: { type: 'text_delta', text: 'a' } })).toEqual({
    text: 'a',
  });
  expect(
    decodeConversationEvent({ candidates: [{ content: { parts: [{ text: 'b' }] } }] }),
  ).toEqual({ text: 'b' });
  expect(
    decodeConversationEvent({ type: 'response.output_text.delta', delta: 'responses text' }),
  ).toEqual({ text: 'responses text' });
  expect(buildConversationEnvelope({ ...options, protocol: 'responses' }, messages)).toMatchObject({
    path: '/v1/responses',
    jsonBody: { model: options.model, instructions: options.system, max_output_tokens: 123 },
  });
});

it('uploads attachments once and replays real file references with conversation history', async () => {
  mocks.buffered.mockResolvedValue({ status: 'succeeded', result: { id: 'file-metapi-real' } });
  mocks.stream.mockResolvedValue(undefined);
  await act(() =>
    controller.start(options, 'read this', false, [
      { filename: 'note.txt', mimeType: 'text/plain', data: 'data:text/plain;base64,aGk=' },
    ]),
  );
  expect(mocks.buffered).toHaveBeenCalledTimes(1);
  expect(mocks.buffered.mock.calls[0]?.[0]).toMatchObject({
    path: '/v1/files',
    downstreamKeyId: 9,
    requestKind: 'multipart',
  });
  expect(JSON.stringify(mocks.stream.mock.calls[0]?.[0])).toContain('file-metapi-real');
  await act(() => controller.start(options, 'follow up'));
  expect(mocks.buffered).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(mocks.stream.mock.calls[1]?.[0])).toContain('file-metapi-real');
});
