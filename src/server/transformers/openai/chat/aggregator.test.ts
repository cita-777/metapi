import { expect, it } from 'vitest';
import { applyOpenAiChatStreamEvent, createOpenAiChatAggregateState, finalizeOpenAiChatAggregate } from './aggregator.js';
import { normalizeOpenAiChatFinalToNormalized } from './responseBridge.js';

it('只为实际出现的工具序号分配槽位，交错参数按序号合并并升序输出', () => {
  const state = createOpenAiChatAggregateState();
  const append = (index: number, argumentsDelta: string) => applyOpenAiChatStreamEvent(state, {
    toolCallDeltas: [{ index, id: 'call_' + index, argumentsDelta }],
  });
  append(65_537, '{"b":');
  append(2, '{"a":');
  expect(state.choices.get(0)?.toolCalls.size).toBe(2);
  append(2 ** 32, '{}');
  append(2, '1}');
  append(65_537, '2}');
  expect(state.choices.get(0)?.toolCalls.size).toBe(3);
  const result = finalizeOpenAiChatAggregate(state, normalizeOpenAiChatFinalToNormalized({}, 'model', ''));
  expect(result.finishReason).toBe('tool_calls');
  expect(result.toolCalls).toEqual([
    { id: 'call_2', name: '', arguments: '{"a":1}' },
    { id: 'call_65537', name: '', arguments: '{"b":2}' },
    { id: 'call_4294967296', name: '', arguments: '{}' },
  ]);
});
