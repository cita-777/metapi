import { describe, expect, it } from 'vitest';

import { collectResponsesHistoryItem, responsesHistoryOutput } from './history.js';
import {
  extractResponsesTerminalResponseId,
  isResponsesPreviousResponseNotFoundError,
  shouldInferResponsesPreviousResponseId,
  stripResponsesPreviousResponseId,
  withResponsesPreviousResponseId,
} from './continuation.js';

describe('responses continuation helpers', () => {
  it('稀疏终帧只给第二个工具的调用 ID，按调用归属补齐原文，保留显式快照', () => {
    const items = new Map<number, Record<string, unknown>>();
    const snapshot = { type: 'custom_tool_call', id: 'ct_b', call_id: 'b', name: 'patch', input: '' };
    for (const call_id of ['a', 'b']) {
      collectResponsesHistoryItem(items, 'response.custom_tool_call_input.delta', { call_id, delta: call_id });
    }
    collectResponsesHistoryItem(items, 'response.output_item.done', { item: snapshot, output_index: 1 });
    const terminal = { type: snapshot.type, call_id: 'b', input: '' };
    expect(responsesHistoryOutput(items, [terminal], true)).toEqual([{ ...snapshot, input: 'b' }]);
    expect(responsesHistoryOutput(items, [{ ...terminal, input: '{}' }], true)).toEqual([{ ...snapshot, input: '{}' }]);
    expect(responsesHistoryOutput(items, [{ ...snapshot, id: 'ct_c' }], true)).toEqual([{ ...snapshot, id: 'ct_c' }]);
    expect(terminal.input).toBe('');
    expect(snapshot.input).toBe('');
  });

  it('按已声明的段落顺序接收正文和拒答，不为缺失段落扩展数组', () => {
    const items = new Map<number, Record<string, unknown>>();
    const message = { type: 'message', role: 'assistant', id: 'msg' };
    const part = { type: 'output_text', text: '内容' };
    const position = { item_id: message.id, output_index: 0 };
    collectResponsesHistoryItem(items, 'response.content_part.done', { ...position, part, content_index: 0 });
    collectResponsesHistoryItem(items, 'response.refusal.delta', { ...position, delta: '拒答', content_index: 1 });
    collectResponsesHistoryItem(items, 'response.content_part.done', {
      ...position, part: { type: 'refusal', refusal: '' }, content_index: 1,
    });
    collectResponsesHistoryItem(items, 'response.output_text.delta', { ...position, delta: '跳过', content_index: 100_000 });
    expect(responsesHistoryOutput(items, [{ ...message, content: [] }], true)).toEqual([{
      ...message, content: [part, { type: 'refusal', refusal: '拒答' }],
    }]);
  });

  it.each([
    ['message', 'output_text', 'content', 'output_text'],
    ['reasoning', 'reasoning_summary_text', 'summary', 'summary_text'],
  ] as const)('先到达的 %s 增量随项目 ID 迁移到显式下标，历史只保留一项', (type, delta, field, partType) => {
    const items = new Map<number, Record<string, unknown>>();
    collectResponsesHistoryItem(items, 'response.' + delta + '.delta', { item_id: 'item_1', delta: '保留' });
    collectResponsesHistoryItem(items, 'response.output_item.done', {
      output_index: 1, item: { type, id: 'item_1', [field]: [], status: 'completed' },
    });
    expect([...items]).toEqual([[1, {
      type, id: 'item_1', status: 'completed', [field]: [{ type: partType, text: '保留' }],
    }]]);
  });

  it('正文和思考的增量到达顺序与显式下标相反时都能保留', () => {
    const items = new Map<number, Record<string, unknown>>();
    collectResponsesHistoryItem(items, 'response.output_text.delta', { item_id: 'msg', delta: '正文' });
    collectResponsesHistoryItem(items, 'response.reasoning_summary_text.delta', { item_id: 'rs', delta: '思考' });
    collectResponsesHistoryItem(items, 'response.output_item.done', { output_index: 1, item: { type: 'message', id: 'msg' } });
    collectResponsesHistoryItem(items, 'response.output_item.done', { output_index: 0, item: { type: 'reasoning', id: 'rs' } });
    expect(items.get(0)).toMatchObject({ id: 'rs', summary: [{ text: '思考' }] });
    expect(items.get(1)).toMatchObject({ id: 'msg', content: [{ text: '正文' }] });
  });

  it('infers previous_response_id only for tool-output follow-up turns that omit it', () => {
    expect(shouldInferResponsesPreviousResponseId({
      input: [{
        type: 'function_call_output',
        call_id: 'call_1',
        output: '{"ok":true}',
      }],
    }, 'resp_prev_1')).toBe(true);

    expect(shouldInferResponsesPreviousResponseId({
      previous_response_id: 'resp_existing',
      input: [{
        type: 'function_call_output',
        call_id: 'call_1',
        output: '{"ok":true}',
      }],
    }, 'resp_prev_1')).toBe(false);

    expect(shouldInferResponsesPreviousResponseId({
      input: [{
        type: 'message',
        role: 'user',
        content: [{ type: 'input_text', text: 'hello' }],
      }],
    }, 'resp_prev_1')).toBe(false);
  });

  it('adds and removes previous_response_id without mutating other fields', () => {
    const body = {
      model: 'gpt-5.4',
      input: [{
        type: 'function_call_output',
        call_id: 'call_1',
        output: '{"ok":true}',
      }],
    };

    const withPrevious = withResponsesPreviousResponseId(body, 'resp_prev_1');
    expect(withPrevious).toMatchObject({
      model: 'gpt-5.4',
      previous_response_id: 'resp_prev_1',
    });

    const stripped = stripResponsesPreviousResponseId(withPrevious);
    expect(stripped.removed).toBe(true);
    expect(stripped.body.previous_response_id).toBeUndefined();
    expect(stripped.body.input).toEqual(body.input);
  });

  it('detects previous_response_not_found from either raw text or structured payloads', () => {
    expect(isResponsesPreviousResponseNotFoundError({
      rawErrText: JSON.stringify({
        error: {
          code: 'previous_response_not_found',
          message: 'previous_response_not_found',
        },
      }),
    })).toBe(true);

    expect(isResponsesPreviousResponseNotFoundError({
      payload: {
        type: 'response.failed',
        response: {
          error: {
            message: 'Previous response id not found',
            type: 'invalid_request_error',
          },
        },
      },
    })).toBe(true);

    expect(isResponsesPreviousResponseNotFoundError({
      rawErrText: JSON.stringify({
        error: {
          code: 'rate_limit_exceeded',
          message: 'too many requests',
        },
      }),
    })).toBe(false);
  });

  it.each([
    { type: 'response.completed', response: { id: 'resp_bad', status: 'completed', error: { message: 'failed' } } },
    { type: 'response.completed', error: { message: 'failed' }, response: { id: 'resp_bad' } },
    { type: 'response.completed', response: { id: 'resp_bad', status: 'incomplete' } },
    { type: 'response.completed', response: { id: 'resp_bad', status: 'in_progress' } },
    { type: 'response.completed', response: { id: 'resp_bad', status: null } },
    { type: 'response.failed', response: { id: 'resp_bad' } },
    { type: 'response.incomplete', response: { id: 'resp_bad', status: 'failed' } },
    { id: 'resp_bad', object: 'response', status: 'failed' },
    { response: { id: 'resp_bad', status: 'completed', error: { message: 'failed' } } },
  ])('错误或状态冲突的终帧不提供续接 ID %#', (payload) => {
    expect(extractResponsesTerminalResponseId(payload)).toBeNull();
  });

  it('extracts terminal response ids from responses payloads and websocket terminal events', () => {
    expect(extractResponsesTerminalResponseId({
      id: 'resp_1',
      object: 'response',
      status: 'completed',
    })).toBe('resp_1');

    expect(extractResponsesTerminalResponseId({
      type: 'response.completed',
      response: { id: 'resp_2', error: null },
    })).toBe('resp_2');

    expect(extractResponsesTerminalResponseId({
      type: 'response.incomplete',
      response: { id: 'resp_limit', status: 'incomplete' },
    })).toBe('resp_limit');

    expect(extractResponsesTerminalResponseId({
      type: 'response.created',
      response: {
        id: 'resp_3',
        status: 'in_progress',
      },
    })).toBeNull();

    expect(extractResponsesTerminalResponseId({
      id: 'resp_in_progress',
      object: 'response',
      status: 'in_progress',
    })).toBeNull();
  });
});
