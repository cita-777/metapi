import { describe, expect, it } from 'vitest';

import {
  unwrapGeminiCliRequest,
  unwrapGeminiCliPayload,
  wrapGeminiCliRequest,
} from './cliBridge.js';

describe('gemini cli bridge', () => {
  it('wraps Gemini CLI requests with project and stripped request model', () => {
    expect(wrapGeminiCliRequest({
      modelName: 'models/gemini-2.5-pro',
      projectId: 'project-123',
      request: {
        model: 'ignored-model',
        contents: [{ role: 'user', parts: [{ text: 'hello' }] }],
      },
    })).toEqual({
      project: 'project-123',
      model: 'models/gemini-2.5-pro',
      request: {
        contents: [{ role: 'user', parts: [{ text: 'hello' }] }],
      },
    });
  });

  it('unwraps Gemini CLI payload envelopes to the response body', () => {
    expect(unwrapGeminiCliPayload({ response: { ok: true }, project: 'p' })).toEqual({ ok: true });
    expect(unwrapGeminiCliPayload({ ok: true })).toEqual({ ok: true });
    expect(unwrapGeminiCliPayload('raw')).toBe('raw');
  });

  it('从下游直传和嵌套请求中提取内容，不把客户端项目和模型字段转到原生 API', () => {
    const contents = [{ parts: [{ text: 'hello' }] }];
    expect(unwrapGeminiCliRequest({ model: 'outer', contents })).toEqual({ contents });
    expect(unwrapGeminiCliRequest({
      project: 'outer', model: 'outer', request: { model: 'inner', contents },
    })).toEqual({ contents });
  });
});
