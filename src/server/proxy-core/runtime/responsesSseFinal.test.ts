import { zstdCompressSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { Response } from 'undici';

import { collectResponsesFinalPayloadFromSse } from './responsesSseFinal.js';

describe('collectResponsesFinalPayloadFromSse', () => {
  it('终帧只列出另一条消息时，不按数组位置补入旧消息的段落', async () => {
    const item = { type: 'message', id: 'msg_b', content: [{ type: 'output_text', text: 'B0' }] };
    const upstream = new Response([
      ...['A0', 'A1'].map((delta, content_index) => ({
        type: 'response.output_text.delta', output_index: 0, item_id: 'msg_a', content_index, delta,
      })),
      { type: 'response.completed', response: { status: 'completed', output: [item] } },
    ].map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join(''));
    const { payload } = await collectResponsesFinalPayloadFromSse(upstream, 'test');
    expect(payload.output).toEqual([item]);
    expect(payload.output_text).toBe('B0');
  });

  it('终帧缺少输出项时，响应和计费都取最后报告的缓存读数', async () => {
    const usage = (cached_tokens: number) => ({ input_tokens: 10, input_tokens_details: { cached_tokens } });
    const upstream = new Response([
      { type: 'response.output_text.delta', delta: '答', usage: usage(3) },
      { type: 'response.completed', response: { status: 'completed', usage: usage(5) } },
    ].map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join(''));
    const { payload, parsedUsage } = await collectResponsesFinalPayloadFromSse(upstream, 'test');
    expect(payload).toMatchObject({ output_text: '答', usage: usage(5) });
    expect(parsedUsage.cacheReadTokens).toBe(5);
  });

  it.each(['completed', 'incomplete'])('聚合整包时补齐 %s 终帧里缺失的工具输入和推理摘要', async (status) => {
    const tool = { type: 'custom_tool_call', id: 'ct_one', call_id: 'call_one', name: 'patch', input: '' };
    const reasoning = { type: 'reasoning', id: 'rs_one', summary: [{ type: 'summary_text', text: '' }] };
    const usage = { input_tokens: 2, output_tokens: 3, total_tokens: 5 };
    const frames = [
      { type: 'response.output_item.added', output_index: 0, item: tool },
      { type: 'response.custom_tool_call_input.delta', output_index: 0, item_id: tool.id, delta: '{} tail' },
      { type: 'response.reasoning_summary_text.delta', output_index: 1, item_id: reasoning.id, delta: '摘要' },
      { type: 'response.' + status, response: { id: 'resp_1', status, usage, output: [tool, reasoning] } },
    ];
    const upstream = new Response(frames.map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join(''));
    const { payload } = await collectResponsesFinalPayloadFromSse(upstream, 'test');
    expect(payload).toMatchObject({ id: 'resp_1', status, usage, output: [
      { ...tool, input: '{} tail' }, { ...reasoning, summary: [{ type: 'summary_text', text: '摘要' }] },
    ] });
  });

  it('只有 event 字段标明类型时也保留增量和未完成原因', async () => {
    const upstream = new Response(
      'event: response.output_text.delta\ndata: {"delta":"部分内容","output_index":0}\n\n'
      + 'event: response.incomplete\ndata: {"response":{"id":"resp_short","incomplete_details":{"reason":"max_output_tokens"}}}\n\n',
    );
    const { payload } = await collectResponsesFinalPayloadFromSse(upstream, 'test');
    expect(payload).toMatchObject({
      id: 'resp_short', status: 'incomplete', output_text: '部分内容', incomplete_details: { reason: 'max_output_tokens' },
    });
  });

  it.each(['completed', 'incomplete'])('结算沿用各帧已报告的用量，%s 的原始用量保持原样', async (status) => {
    const begin = { input_tokens: 10, input_tokens_details: { cached_tokens: 3 } };
    const end = { output_tokens: 2 };
    const upstream = new Response([
      { type: 'response.created', response: { usage: begin } },
      { type: 'response.' + status, response: { status, output: [], usage: end } },
    ].map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join(''));
    const result = await collectResponsesFinalPayloadFromSse(upstream, 'test');
    expect(result.payload.usage).toEqual(end);
    expect(result.parsedUsage).toMatchObject({
      promptTokens: 10, completionTokens: 2, totalTokens: 12, cacheReadTokens: 3,
    });
  });

  it.each([
    [0, undefined], [0, { input_tokens: 100, output_tokens: 5 }], [90, { input_tokens: 100, output_tokens: 5 }],
  ] as const)('聚合 SSE 时保留此前报告的缓存 %i，终帧用量为 %j', async (cached_tokens, usage) => {
    const start = { id: 'resp_usage', model: 'gpt-5.4', usage: { input_tokens: 100, input_tokens_details: { cached_tokens } } };
    const end = { id: start.id, model: start.model, status: 'completed', output: [], usage };
    const upstream = new Response([
      'event: response.created', 'data: ' + JSON.stringify({ type: 'response.created', response: start }), '',
      'event: response.completed', 'data: ' + JSON.stringify({ type: 'response.completed', response: end }), '',
      'data: [DONE]', '',
    ].join('\n'));
    const { payload, parsedUsage } = await collectResponsesFinalPayloadFromSse(upstream, start.model);
    if (usage) expect(payload.usage).toEqual(usage);
    expect(parsedUsage.reportedCache).toMatchObject({ read: cached_tokens, includedInPrompt: true });
  });

  it('treats event:error payloads as upstream failures', async () => {
    const upstream = new Response([
      'event: error',
      'data: {"error":{"message":"quota exceeded"},"type":"error"}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4')).resolves.toMatchObject({
      failure: { status: 502, reason: 'quota exceeded' }, upstreamUsagePresent: false,
    });
  });

  it.each(['response.completed', 'response.failed', 'response.incomplete'])(
    '%s 声明失败时合并早先和终帧的用量，不能补成成功响应', async (type) => {
      const upstream = new Response([
        { type: 'response.created', response: { usage: { input_tokens: 3 } } },
        { type: 'response.output_text.delta', delta: 'partial' },
        { type, response: { status: 'failed', output: [], usage: { output_tokens: 2 } } },
      ].map((event) => 'data: ' + JSON.stringify(event) + '\n\n').join(''));
      await expect(collectResponsesFinalPayloadFromSse(upstream, 'test')).resolves.toMatchObject({
        payload: {}, failure: { status: 502 }, upstreamUsagePresent: true,
        parsedUsage: { promptTokens: 3, completionTokens: 2, totalTokens: 5 },
      });
    },
  );

  it('失败帧没有用量时仍保留此前上报的显式零', async () => {
    const upstream = new Response('data: {"type":"response.created","response":{"usage":{"input_tokens":0}}}\n\n'
      + 'data: {"type":"response.failed"}\n\n');
    await expect(collectResponsesFinalPayloadFromSse(upstream, 'test')).resolves.toMatchObject({
      failure: { status: 502 }, upstreamUsagePresent: true, parsedUsage: { totalTokens: 0 },
    });
  });

  it('prefers aggregated stream content when response.completed only carries an empty output array', async () => {
    const upstream = new Response([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_empty_completed","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.output_item.added',
      'data: {"type":"response.output_item.added","output_index":0,"item":{"id":"msg_empty_completed","type":"message","role":"assistant","status":"in_progress","content":[]}}',
      '',
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","output_index":0,"item_id":"msg_empty_completed","delta":"pong"}',
      '',
      'event: response.completed',
      'data: {"type":"response.completed","response":{"id":"resp_empty_completed","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_empty_completed',
          status: 'completed',
          output: [
            {
              id: 'msg_empty_completed',
              type: 'message',
              role: 'assistant',
              status: 'completed',
              content: [
                {
                  type: 'output_text',
                  text: 'pong',
                },
              ],
            },
          ],
          output_text: 'pong',
          usage: {
            input_tokens: 3,
            output_tokens: 1,
            total_tokens: 4,
          },
        },
      });
  });

  it('decodes zstd-compressed responses SSE before aggregating the final payload', async () => {
    const upstream = new Response(zstdCompressSync(Buffer.from([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_zstd_completed","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.output_item.added',
      'data: {"type":"response.output_item.added","output_index":0,"item":{"id":"msg_zstd_completed","type":"message","role":"assistant","status":"in_progress","content":[]}}',
      '',
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","output_index":0,"item_id":"msg_zstd_completed","delta":"你好，来自 zstd 聚合 SSE"}',
      '',
      'event: response.completed',
      'data: {"type":"response.completed","response":{"id":"resp_zstd_completed","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'))), {
      status: 200,
      headers: {
        'content-encoding': 'zstd',
        'content-type': 'text/event-stream; charset=utf-8',
      },
    });

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_zstd_completed',
          status: 'completed',
          output_text: '你好，来自 zstd 聚合 SSE',
        },
        rawText: expect.stringContaining('你好，来自 zstd 聚合 SSE'),
      });
  });

  it('returns response.incomplete payloads instead of treating them as upstream failures', async () => {
    const upstream = new Response([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_incomplete_terminal","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.incomplete',
      'data: {"type":"response.incomplete","response":{"id":"resp_incomplete_terminal","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_incomplete_1","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial answer"}]}],"output_text":"partial answer","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_incomplete_terminal',
          status: 'incomplete',
          output_text: 'partial answer',
          incomplete_details: {
            reason: 'max_output_tokens',
          },
        },
      });
  });

  it('returns response.incomplete terminal payloads instead of throwing', async () => {
    const upstream = new Response([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_incomplete_1","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","output_index":0,"item_id":"msg_incomplete_1","delta":"partial"}',
      '',
      'event: response.incomplete',
      'data: {"type":"response.incomplete","response":{"id":"resp_incomplete_1","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_incomplete_1","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial"}]}],"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_incomplete_1',
          status: 'incomplete',
          incomplete_details: {
            reason: 'max_output_tokens',
          },
          output_text: 'partial',
        },
      });
  });

  it('treats response.incomplete as terminal even when only response.output carries the visible text', async () => {
    const upstream = new Response([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_incomplete_output_only","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.incomplete',
      'data: {"type":"response.incomplete","response":{"id":"resp_incomplete_output_only","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_incomplete_output_only","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial from output"}]}],"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_incomplete_output_only',
          status: 'incomplete',
          output: [
            {
              id: 'msg_incomplete_output_only',
              type: 'message',
              role: 'assistant',
              status: 'incomplete',
              content: [
                {
                  type: 'output_text',
                  text: 'partial from output',
                },
              ],
            },
          ],
          output_text: 'partial from output',
          incomplete_details: {
            reason: 'max_output_tokens',
          },
        },
      });
  });

  it('preserves incomplete item status when response.incomplete needs aggregate output repair', async () => {
    const upstream = new Response([
      'event: response.created',
      'data: {"type":"response.created","response":{"id":"resp_incomplete_repair","model":"gpt-5.4","created_at":1706000000,"status":"in_progress","output":[]}}',
      '',
      'event: response.output_item.added',
      'data: {"type":"response.output_item.added","output_index":0,"item":{"id":"msg_incomplete_repair","type":"message","role":"assistant","status":"in_progress","content":[]}}',
      '',
      'event: response.output_text.delta',
      'data: {"type":"response.output_text.delta","output_index":0,"item_id":"msg_incomplete_repair","delta":"partial repair"}',
      '',
      'event: response.incomplete',
      'data: {"type":"response.incomplete","response":{"id":"resp_incomplete_repair","model":"gpt-5.4","status":"incomplete","output":[],"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}',
      '',
      'data: [DONE]',
      '',
    ].join('\n'));

    await expect(collectResponsesFinalPayloadFromSse(upstream, 'gpt-5.4'))
      .resolves
      .toMatchObject({
        payload: {
          id: 'resp_incomplete_repair',
          status: 'incomplete',
          output: [
            {
              id: 'msg_incomplete_repair',
              type: 'message',
              role: 'assistant',
              status: 'incomplete',
              content: [
                {
                  type: 'output_text',
                  text: 'partial repair',
                },
              ],
            },
          ],
          output_text: 'partial repair',
          incomplete_details: {
            reason: 'max_output_tokens',
          },
        },
      });
  });
});

it('聚合单 CR 流时未报告的用量不会变成零', async () => {
  const { payload } = await collectResponsesFinalPayloadFromSse(new Response(
    'data: {"type":"response.refusal.delta","delta":"拒答"}\r\r'
    + 'data: {"type":"response.completed","response":{"status":"completed","output":[]}}\r\r',
  ), 'model');
  expect(payload.output).toMatchObject([{ content: [{ type: 'refusal', refusal: '拒答' }] }]);
  expect(payload.usage).toBeUndefined();
});

it('没有 Responses 终帧时不能把已有正文补成成功的整包', async () => {
  await expect(collectResponsesFinalPayloadFromSse(new Response(
    'data: {"type":"response.output_text.delta","delta":"片段"}\r\rdata: [DONE]\r\r',
  ), 'model')).resolves.toMatchObject({ failure: { status: 502 }, upstreamUsagePresent: false });
});
