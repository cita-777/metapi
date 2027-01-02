import Fastify, { type FastifyRequest } from 'fastify';
import { expect, it, vi } from 'vitest';
import { originalRequestText, registerOriginalRequestCapture } from './originalRequestCapture.js';
import { decideOriginalRequest, prepareOriginalRequest, serializeProxyRequest } from './originalRequest.js';
import { patchOriginalModel } from './originalModel.js';
import { clientRequest } from '../../../test/fixtures/clients/index.mjs';

const enabled = vi.hoisted(() => vi.fn().mockReturnValue(false));
vi.mock('../services/originalContentSites.js', () => ({ mayHaveOriginalContentSite: enabled }));

const path = '/v1/messages';
const source = ' \n{ "model": "same", "other": {"value": 1e0} }';
const input = {
  downstreamPath: path, upstreamPath: path, requestedModel: 'same', model: 'same',
  enabled: true, credentialsMatch: true, retry: false, session: false, streamChanged: false,
  policy: false, files: false, source, body: JSON.parse(source),
};

it.each([
  [{ enabled: false }, 'disabled'], [{ credentialsMatch: false }, 'credentials'], [{ retry: true }, 'retry'],
  [{ session: true }, 'session'], [{ streamChanged: true }, 'stream'], [{ policy: true }, 'policy'],
  [{ files: true }, 'files'], [{ source: undefined }, 'source'], [{ upstreamPath: '/v1/chat/completions' }, 'protocol'],
  [{ upstreamPath: '/v1/messages/count_tokens' }, 'protocol'],
  [{ downstreamPath: '/v1/responses/compact', upstreamPath: '/responses' }, 'protocol'],
  [{ downstreamPath: '/v1beta/models/demo:generateContent', upstreamPath: '/v1internal:generateContent' }, 'protocol'],
  [{ downstreamPath: '/v1/chat/completions', upstreamPath: '/v1beta/models/demo:generateContent' }, 'protocol'],
  [{ downstreamPath: '/v1/images/generations', upstreamPath: '/v1/images/generations' }, 'protocol'],
  [{ downstreamPath: '/v1/responses', upstreamPath: '/responses' }, 'original'],
  [{ upstreamPath: '/v1/messages?beta=true' }, 'original'],
] as const)('逐次按实际动作和处理要求判定 %o', (patch, mode) => {
  expect(decideOriginalRequest({ ...input, ...patch }).mode).toBe(mode);
});

it('跳过嵌套键和字符串，定位转义键，并正确编码新值', () => {
  const before = ' \r\n{ "nested":[{"model":"old"}, "a\\"}"], "m\\u006fdel" :\t';
  const after = ', "tail":{"model":"old"} } ';
  const text = before + '"o\\u006cd"' + after;
  const body = JSON.parse(text);
  const model = '新\n"\\model';
  expect(patchOriginalModel(text, body, 'old', 'top')?.text).toBe(text);
  expect(patchOriginalModel(text, body, model, 'top')?.text).toBe(before + JSON.stringify(model) + after);
  expect(body.model).toBe('old');
});

it('正文里的转义引号和反斜杠不会遮住后面的模型名', () => {
  const { body } = clientRequest('responsesTextStream', 'gpt-4.1');
  const { model, ...rest } = body;
  for (const length of [0, 1, 15, 16, 17, 32, 65]) {
    const input = '"model": "正文"' + 'x'.repeat(length) + '\\'.repeat(length) + '"\\';
    const source = JSON.stringify({ ...rest, input, model }, null, 2);
    const patched = patchOriginalModel(source, JSON.parse(source), 'mapped', 'top');
    expect(patched?.text).toBe(JSON.stringify({ ...rest, input, model: 'mapped' }, null, 2));
  }
});

it.each([
  ['{"model":"a","mo\\u0064el":"b"}', 'top'],
  ['{"model":"a","mo\\u0064el":"b"}', 'path'],
  ['{"model":1}', 'top'],
  ['{"nested":{"model":"a"}}', 'top'],
  ['{"generateContentRequest":{"contents":[]}}', 'count'],
  ['{"generate_content_request":{"contents":[]}}', 'count'],
  ['{"generateContentRequest":{"model":"a","model":"b"}}', 'count'],
  ['{"generateContentRequest":{},"generateContentRequest":{"model":"b"}}', 'count'],
] as const)('模型位置不唯一或不可替换时放弃字节 %s', (text, kind) => {
  expect(patchOriginalModel(text, JSON.parse(text), 'x', kind)).toBeNull();
});

it.each(['gemini', 'geminiStream'] as const)('带 BOM 的 %s 请求使用解析后的正文', (name) => {
  const { body } = clientRequest(name, 'gemini-2.5-flash');
  const text = JSON.stringify(body);
  expect(patchOriginalModel('\uFEFF' + text, body, 'mapped', 'path')).toBeNull();
  expect(patchOriginalModel(text, body, 'mapped', 'path')?.text).toBe(text);
});

it('Gemini 计数没有嵌套生成请求时只映射路径，保留正文', () => {
  const text = ' { "contents": [] } ';
  expect(patchOriginalModel(text, JSON.parse(text), 'mapped', 'count')?.text).toBe(text);
});

it('不保留未开启的正文，复用解析与校验，并在发送或响应结束后释放', async () => {
  const app = Fastify();
  registerOriginalRequestCapture(app);
  let last: FastifyRequest | undefined;
  const selected = {
    site: { id: 1, platform: 'claude', preserveOriginalContent: true },
    account: { extraConfig: null, accessToken: '' }, tokenValue: 'synthetic',
  };
  app.post(path, async (request) => {
    last = request;
    if (!originalRequestText(request)) return 'skipped';
    const build = () => prepareOriginalRequest({ path, body: {} as Record<string, unknown>, headers: {} }, {
      request, selected, downstreamPath: path, requestedModel: 'same', model: 'same',
    });
    const attempt = build();
    const first = serializeProxyRequest(attempt).body;
    const second = serializeProxyRequest(attempt).body;
    const replaced = build();
    replaced.body = { ...replaced.body };
    const afterReplacement = serializeProxyRequest(replaced).body;
    const next = build();
    const copy = serializeProxyRequest({ ...next, body: { value: 3 } }).body;
    const renewed = build();
    renewed.headers = { 'x-api-key': 'new' };
    const afterRenewal = serializeProxyRequest(renewed).body;
    (next.body.other as { value: number }).value = 2;
    return { first, second, copy, edited: serializeProxyRequest(next).body, renewed: afterRenewal, replaced: afterReplacement };
  });
  const send = (payload: string | Buffer) => app.inject({
    method: 'POST', url: path, headers: { 'content-type': 'application/json' }, payload,
  });
  try {
    expect((await send(source)).body).toBe('skipped');
    enabled.mockReturnValue(true);
    expect((await send(source)).json()).toEqual({
      first: source, second: JSON.stringify(JSON.parse(source)), copy: '{"value":3}', edited: '{"model":"same","other":{"value":2}}',
      renewed: JSON.stringify(JSON.parse(source)), replaced: JSON.stringify(JSON.parse(source)),
    });
    expect(last).toBeDefined();
    expect(originalRequestText(last!)).toBeUndefined();
    expect((await send(Buffer.from([123, 34, 97, 34, 58, 34, 255, 34, 125]))).body).toBe('skipped');
    expect((await send('{"__proto__":{"field":true}}')).statusCode).toBe(400);
  } finally {
    await app.close();
  }
});
