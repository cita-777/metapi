import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import {
  formWithModel,
  ensureMultipartBufferParser,
  parseMultipartFormData,
} from './multipart.js';

describe('multipart service helpers', () => {
  it.each([
    ['multipart/form-data; boundary=abc', { model: 'image', prompt: 'hello' }],
    ['MULTIPART/FORM-DATA; boundary=abc', { model: 'image', prompt: 'hello' }],
    ['application/json', {}],
  ])('同一实例重复注册后按请求类型读取字段 %s', async (contentType, expected) => {
    const app = Fastify();
    try {
      ensureMultipartBufferParser(app);
      ensureMultipartBufferParser(app);
      app.post('/', async (request) => {
        const form = await parseMultipartFormData(request);
        return form ? Object.fromEntries(form) : {};
      });
      const response = await app.inject({
        method: 'POST', url: '/', headers: { 'content-type': contentType },
        payload: contentType === 'application/json' ? '{}' : [
          '--abc', 'Content-Disposition: form-data; name="model"', '', 'image',
          '--abc', 'Content-Disposition: form-data; name="prompt"', '', 'hello',
          '--abc--', '',
        ].join('\r\n'),
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual(expected);
    } finally {
      await app.close();
    }
  });

  it.each([true, false])('提交表单时写入实际模型，保留重名附件和其他字段（已有模型 %s）', async (hasModel) => {
    const form = new FormData();
    if (hasModel) form.append('model', 'old-model');
    form.append('response_format', 'json');
    form.append('file', new File(['one'], 'input.txt', { type: 'text/plain' }));
    form.append('file', new File(['two'], 'second.txt', { type: 'text/plain' }));

    const next = formWithModel(form, 'new-model');
    expect(next.getAll('model')).toEqual(['new-model']);
    expect(form.get('model')).toBe(hasModel ? 'old-model' : null);
    expect(next.get('response_format')).toBe('json');
    const files = next.getAll('file');
    expect(files.map(file => typeof file === 'string' ? file : file.name)).toEqual(['input.txt', 'second.txt']);
    expect(await Promise.all(files.map(file => typeof file === 'string' ? file : file.text()))).toEqual(['one', 'two']);
  });
});
