import { describe, expect, it } from 'vitest';
import { channel, route } from '@/testing/records';
import type { MarketplaceModel } from '../../../../api';
import { errorMessage, proxyErrorText } from './proxyError';
import {
  multipartFields,
  parseBody,
  resultId,
  resultImages,
  suggestModel,
  templateDraft,
} from './requestKinds';
import { channelsFor, conversationOptions, DEFAULT_SETTINGS } from './RequestOptions';
import { buildConversationEnvelope, decodeConversationEvent, splitThinking } from './useConversation';

const model = (name: string, available = true, routeIds: number[] = []) =>
  ({ name, routeIds, accounts: [{ id: 1, available }] }) as unknown as MarketplaceModel;

describe('可以指定的通道', () => {
  it.each([
    ['完全同名', route({ modelPattern: 'gpt-x' }), 1],
    ['通配', route({ modelPattern: 'gpt-*' }), 1],
    ['正则', route({ modelPattern: 're:^gpt-.$' }), 1],
    ['别名', route({ modelPattern: 'other', displayName: 'gpt-x' }), 1],
    ['不匹配', route({ modelPattern: 'claude-*' }), 0],
    ['路由已停用', route({ modelPattern: 'gpt-*', enabled: false }), 0],
  ])('%s', (_name, record, count) => {
    expect(channelsFor('gpt-x', [], [record])).toHaveLength(count);
  });

  it('模型目录登记的路由也算，同一条通道只列一次', () => {
    const shared = channel({ id: 4 });
    const routes = [
      route({ id: 1, modelPattern: 'group', channels: [shared] }),
      route({ id: 2, modelPattern: 'gpt-x', channels: [shared] }),
    ];
    expect(channelsFor('gpt-x', [model('gpt-x', true, [1])], routes).map((item) => item.id)).toEqual([4]);
  });

  it('有几层优先级时按顺序排并写出来，只有一层时不写', () => {
    const labels = (...priorities: number[]) =>
      channelsFor('gpt-x', [], [
        route({
          modelPattern: 'gpt-x',
          channels: priorities.map((priority, index) => channel({ id: index + 1, priority })),
        }),
      ]).map((item) => item.label);
    expect(labels(1, 0)).toEqual(['P0 站点 2 user-2', 'P1 站点 1 user-1']);
    expect(labels(0, 0)).toEqual(['站点 1 user-1', '站点 2 user-2']);
  });

  it('没有选模型时不列', () => {
    expect(channelsFor(' ', [], [route({ modelPattern: '*' })])).toEqual([]);
  });
});

describe('参数', () => {
  it('留空的数值不发送，填 0 要发送', () => {
    const options = conversationOptions('m', { ...DEFAULT_SETTINGS, temperature: '0', topP: ' ' }, {});
    expect(options.temperature).toBe(0);
    expect(options).not.toHaveProperty('topP');
  });
});

describe('错误说明', () => {
  it.each([
    ['No available channels for gpt-x', '这个模型现在没有可用的通道'],
    ['[upstream:/v1/chat] Upstream returned HTTP 500: boom', '上游返回 HTTP 500：boom'],
    ['Upstream returned HTTP 503', '上游返回 HTTP 503'],
    ['Upstream request failed: reset', '请求上游失败：reset'],
    ['额度不足', '额度不足'],
  ])('%s', (message, expected) => expect(proxyErrorText(message)).toBe(expected));

  it.each([
    ['超时', '超时'],
    [{ message: '超时' }, '超时'],
    [{ error: { message: '超时' } }, '超时'],
    [{ code: 7 }, '{"code":7}'],
    [undefined, '请求失败'],
  ])('%j', (value, expected) => expect(errorMessage(value)).toBe(expected));
});

describe('各类请求', () => {
  it.each([
    ['raw', 'chat'],
    ['embeddings', 'bge-large'],
    ['images', 'flux-pro'],
    ['videos', ''],
    ['search', ''],
  ] as const)('%s 默认选 %s', (kind, expected) => {
    const models = [model('dall-e-3', false), model('flux-pro'), model('bge-large')];
    expect(suggestModel(kind, models, 'chat')).toBe(expected);
  });

  it('模板带上模型；搜索的正文没有模型字段', () => {
    expect(JSON.parse(templateDraft('embeddings', 'bge').body)).toMatchObject({ model: 'bge' });
    expect(JSON.parse(templateDraft('search', 'bge').body)).not.toHaveProperty('model');
  });

  it.each([
    ['{"a":1}', { a: 1 }],
    ['[1]', null],
    ['null', null],
    ['{', null],
  ])('正文 %s', (text, expected) => expect(parseBody(text)).toEqual(expected));

  it('表单字段里文字原样，其他写成 JSON', () => {
    expect(multipartFields({ a: 'x', b: 2, c: [1] })).toEqual({ a: 'x', b: '2', c: '[1]' });
  });

  it('只预览网址和 base64 图片', () => {
    expect(
      resultImages({
        data: [{ url: 'https://img.example.test/a.png' }, { b64_json: 'AA' }, { url: 'javascript:void 0' }, null],
      }),
    ).toEqual(['https://img.example.test/a.png', 'data:image/png;base64,AA']);
    expect(resultImages({ data: 'x' })).toEqual([]);
  });

  it('读取返回的编号', () => {
    expect(resultId({ id: 'v1' })).toBe('v1');
    expect(resultId({ id: 3 })).toBe('');
    expect(resultId(null)).toBe('');
  });
});

describe('Responses 的失败原因', () => {
  it.each([
    ['response.failed', { type: 'response.failed', response: { error: { message: '额度用完' } } }, '额度用完'],
    ['error 事件', { type: 'error', message: '连接中断' }, '连接中断'],
    ['没有说明', { type: 'error' }, '上游返回错误'],
  ])('%s', (_name, event, error) => {
    expect(decodeConversationEvent(event)).toEqual({ text: '', error });
  });

  it('error 是 null 时不算失败', () => {
    expect(decodeConversationEvent({ type: 'response.completed', error: null, response: { error: null } }).error).toBeUndefined();
  });
});

describe('思考过程', () => {
  it.each([
    ['chat reasoning_content', { choices: [{ delta: { reasoning_content: '想' } }] }],
    ['chat reasoning', { choices: [{ delta: { reasoning: '想' } }] }],
    ['chat 非流式', { choices: [{ message: { reasoning_content: '想', content: '' } }] }],
    ['claude 流式', { type: 'content_block_delta', delta: { type: 'thinking_delta', thinking: '想' } }],
    ['claude 非流式', { content: [{ type: 'thinking', thinking: '想' }] }],
    ['gemini', { candidates: [{ content: { parts: [{ text: '想', thought: true }] } }] }],
    ['responses 流式', { type: 'response.reasoning_summary_text.delta', delta: '想' }],
    ['responses 非流式', { output: [{ type: 'reasoning', summary: [{ type: 'summary_text', text: '想' }] }] }],
  ])('%s 与正文分开', (_name, event) => {
    expect(decodeConversationEvent(event)).toMatchObject({ text: '', reasoning: '想' });
  });

  it('正文事件不算思考过程', () => {
    expect(decodeConversationEvent({ choices: [{ delta: { content: '答' } }] })).toEqual({ text: '答' });
  });

  it.each([
    ['<think>想</think>\n\n答', { text: '答', reasoning: '想' }],
    ['<think>还在想', { text: '', reasoning: '还在想' }],
    ['标签 <think> 出现在中间', { text: '标签 <think> 出现在中间', reasoning: '' }],
  ])('%s', (text, expected) => expect(splitThinking(text)).toEqual(expected));

  it('正文开头的思考不带进下一次请求，用户写的标签原样发送', () => {
    const envelope = buildConversationEnvelope(conversationOptions('m', DEFAULT_SETTINGS, {}), [
      { id: '1', role: 'user', text: '<think>我写的</think>' },
      { id: '2', role: 'assistant', text: '<think>想</think>答', status: 'complete' },
      { id: '3', role: 'user', text: '继续' },
    ]);
    expect((envelope.jsonBody as { messages: unknown }).messages).toEqual([
      { role: 'user', content: '<think>我写的</think>' },
      { role: 'assistant', content: '答' },
      { role: 'user', content: '继续' },
    ]);
  });
});
