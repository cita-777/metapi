import '../../test-fixtures/isolatedDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it } from 'vitest';
import { detectSite } from '../siteDetector.js';
import { OpenAiAdapter } from './openai.js';
import { ClaudeAdapter } from './claude.js';
import { CodexAdapter } from './codex.js';
import { GeminiAdapter } from './gemini.js';

const providers = [
  { adapter: new OpenAiAdapter(), host: 'api.openai.com', path: '/v1' },
  { adapter: new ClaudeAdapter(), host: 'api.anthropic.com', path: '/v1' },
  { adapter: new CodexAdapter(), host: 'chatgpt.com', path: '/backend-api/codex' },
  { adapter: new GeminiAdapter(), host: 'generativelanguage.googleapis.com', path: '/v1beta' },
];

describe('official provider detection', () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  it('不会按共用的服务地址选择 Google 授权方', async () => {
    expect(await detectSite('https://cloudcode-pa.googleapis.com')).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(providers)('keeps $host detection inside the parsed origin', async ({ adapter, host, path }) => {
    expect(await adapter.detect(`https://${host}${path}`)).toBe(true);
    for (const url of [
      `https://example.invalid/${host}${path}`,
      `https://example.invalid/?next=https://${host}${path}`,
      `https://example.invalid/#${host}${path}`,
      `https://${host}.example.invalid${path}`,
      `https://${host}@example.invalid${path}`,
      `https://username:password@${host}${path}`,
      `ftp://${host}${path}`,
    ]) {
      expect(await adapter.detect(url), url).toBe(false);
    }
  });

  it('带 /v1 的地址直接识别失败时，去掉路径后再识别一次', async () => {
    fetchMock.mockImplementation(async (input: unknown) => {
      const target = String(input);
      if (target === 'http://relay.example.test/api/status') {
        return new Response(JSON.stringify({ success: true, data: { system_name: 'New API' } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ error: 'unauthorized' }), {
        status: 401,
        headers: { 'content-type': 'application/json' },
      });
    });

    const detected = await detectSite('http://relay.example.test/v1');
    expect(detected).toEqual({
      url: 'http://relay.example.test',
      platform: 'new-api',
    });
  });
});
