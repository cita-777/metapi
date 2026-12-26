import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const vmCalls: string[] = [];
vi.mock('node:vm', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:vm')>();
  return {
    ...actual,
    createContext: (...args: Parameters<typeof actual.createContext>) => {
      vmCalls.push('createContext');
      return actual.createContext(...args);
    },
    runInContext: (...args: Parameters<typeof actual.runInContext>) => {
      vmCalls.push('runInContext');
      return actual.runInContext(...args);
    },
  };
});

const { solveNewApiAcwScV2, NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE, readNewApiPanelJson } = await import('./newApiShield.js');
const { NewApiAdapter } = await import('./newApi.js');

const CHALLENGE_HTML = readFileSync(new URL('./__fixtures__/anyrouter-challenge.html', import.meta.url), 'utf8');
const CHALLENGE_ACW = '699dbedad126579b6bc0ebb91eaae8d7af3548b5';
const MARKER = '__metapiShieldTestMarker';

afterEach(() => {
  fetchMock.mockReset();
  vmCalls.length = 0;
  delete (globalThis as Record<string, unknown>)[MARKER];
});

describe('new-api shield challenge solver', () => {
  it('普通网页不触发验证页处理，已知但无法处理的验证页只给固定提示', async () => {
    const url = 'https://panel.example.test/api/pricing';
    const signal = AbortSignal.timeout(1000);
    fetchMock.mockResolvedValueOnce(new Response('<html><script>example()</script></html>', {
      headers: { 'content-type': 'text/html' },
    }));
    await expect(readNewApiPanelJson(url, 'ordinary', { signal })).resolves.toBeNull();
    fetchMock.mockResolvedValueOnce(new Response('<html>acw_sc__v2 fixture private</html>', {
      headers: { 'content-type': 'text/html' },
    }));
    await expect(readNewApiPanelJson(url, 'ordinary', { signal })).rejects.toThrow(NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('调用方在 Cookie 读取后取消时不再发送 Bearer 请求', async () => {
    const controller = new AbortController();
    fetchMock.mockResolvedValueOnce(Response.json({ data: [] }));
    await expect(readNewApiPanelJson('https://panel.example.test/api/pricing', 'fixture', {
      signal: controller.signal, preferSessionCookie: true,
    }, () => {
      controller.abort();
      return null;
    })).rejects.toMatchObject({ name: 'AbortError' });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('solves the challenge by parsing data only, without node:vm', () => {
    expect(solveNewApiAcwScV2(CHALLENGE_HTML)).toBe(CHALLENGE_ACW);
    expect(vmCalls).toEqual([]);
  });

  it('does not run upstream-supplied script from the challenge page', async () => {
    // Replace the page's helper functions with script that would leave a marker if executed.
    const marker = `globalThis.${MARKER}=true;`;
    const tampered = CHALLENGE_HTML
      .replace('function a0i(){', `function a0i(){${marker}`)
      .replace('(function(a,c){', `(function(a,c){${marker}`);
    expect(tampered).not.toBe(CHALLENGE_HTML);

    solveNewApiAcwScV2(tampered);
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { password_login_enabled: true } }));
    fetchMock.mockResolvedValueOnce(new Response(tampered, {
      headers: { 'content-type': 'text/html', 'set-cookie': 'cdn_sec_tc=fixture' },
    }));
    await expect(new NewApiAdapter().login('https://fixture.example', 'user', 'pass')).resolves.toEqual({
      success: false, message: 'shield challenge blocked login',
    });
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      'https://fixture.example/api/status', 'https://fixture.example/api/user/login',
    ]);

    expect((globalThis as Record<string, unknown>)[MARKER]).toBeUndefined();
    expect(vmCalls).toEqual([]);
  });

  it('fails closed when the seed cannot be parsed unambiguously', () => {
    expect(solveNewApiAcwScV2('<html><script>var arg1="ABC123";</script></html>')).toBeNull();
    const withoutTable = CHALLENGE_HTML.replace(/function a0i\(\)\{var N=\[[^\]]*\]/, 'function a0i(){var N=[]');
    expect(solveNewApiAcwScV2(withoutTable)).toBeNull();
  });
});
