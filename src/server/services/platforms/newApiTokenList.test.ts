import { afterEach, describe, expect, it, vi } from 'vitest';
import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { NewApiAdapter } from './newApi.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const origin = 'https://new-api.example.com';
const token = `nap_${'A'.repeat(43)}`;
const list = 'GET /api/token/?p=0&size=100';
const batch = 'POST /api/token/batch/keys';
const items = [1, 2, 3].map((id) => ({ id, key: 'fixture****masked', status: 1 }));
const missing = { success: false, message: 'not found' };
const revealed = (id: number) => ({ success: true, data: { key: `fixture-value-${id}` } });

function reply(data: unknown, status = 200) {
  fetchMock.mockResolvedValueOnce(Response.json(data, { status }));
}

function routes() {
  return fetchMock.mock.calls.map(([url, init]) => `${init.method ?? 'GET'} ${url.slice(origin.length)}`);
}

async function sync() {
  let complete = false;
  const result = await new NewApiAdapter().getApiTokens(origin, token, 42, (_, confirmed) => { complete = confirmed; });
  expect(fetchMock.mock.calls.every(([, init]) =>
    init.headers.Authorization === `Bearer ${token}` && init.headers['New-API-User'] === '42'
    && !init.headers.Cookie && init.signal === fetchMock.mock.calls[0][1].signal && init.redirect === 'error')).toBe(true);
  return { masked: result.map(({ key }) => isMaskedTokenValue(key)), complete };
}

afterEach(() => { fetchMock.mockReset(); });

describe('New API 打码 Key 补全', () => {
  it.each([true, false])('批量接口可用时不发起单条请求，返回全部值 %s', async (full) => {
    reply({ success: true, data: { items } });
    reply({ success: true, data: { keys: { 1: 'fixture-one', 2: 'fixture-two', ...(full && { 3: 'fixture-three' }) } } });
    expect(await sync()).toEqual({ masked: [false, false, !full], complete: full });
    expect(routes()).toEqual([list, batch]);
    expect(fetchMock.mock.calls[1][1].body).toBe('{"ids":[1,2,3]}');
  });

  it.each([404, 405, 200, 400])('批量接口明确缺失（%i），串行 POST 并复用方式', async (status) => {
    reply({ success: true, data: { items } });
    reply(status < 404 ? { error: { message: 'Invalid URL (POST /api/token/batch/keys)' } } : missing, status);
    for (const item of items) reply(revealed(item.id));
    expect(await sync()).toEqual({ masked: [false, false, false], complete: true });
    expect(routes()).toEqual([list, batch, ...items.map(({ id }) => `POST /api/token/${id}/key`)]);
  });

  it.each([404, 405, 200])('单条 POST 缺失（%i）改用 GET，跨页不再探测', async (status) => {
    reply({ success: true, data: { page: 1, page_size: 1, total: 2, items: [items[0]] } });
    reply(missing, 404);
    reply({ success: false, message: 'Invalid URL (POST /api/token/1/key)' }, status);
    reply({ success: true, data: 'fixture-one' });
    reply({ success: true, data: { page: 2, page_size: 1, total: 2, items: [items[1]] } });
    reply(revealed(2));
    expect(await sync()).toEqual({ masked: [false, false], complete: false });
    expect(routes()).toEqual([list, batch, 'POST /api/token/1/key', 'GET /api/token/1/key',
      'GET /api/token/?p=2&size=100', 'GET /api/token/2/key']);
  });

  it.each([401, 403, 429, 503, 'timeout', '2fa', 'unexpected'] as const)(
    '批量和单条补全遇到 %s 均停止，保留此前的完整值和后续占位', async (failure) => {
      for (const single of [false, true]) {
        fetchMock.mockReset();
        reply({ success: true, data: { items } });
        if (single) {
          reply(missing, 404);
          reply(revealed(1));
        }
        if (failure === 'timeout') fetchMock.mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'));
        else if (failure === '2fa') reply({ success: true, data: { require_verification: true, key: 'ignored' } });
        else if (failure === 'unexpected') reply({ success: false, message: 'Invalid URL (POST /api/other)' });
        else reply({ success: false, message: 'Invalid URL' }, failure);
        expect(await sync()).toEqual({ masked: [!single, true, true], complete: false });
        expect(routes()).toEqual([list, batch, ...(single ? ['POST /api/token/1/key', 'POST /api/token/2/key'] : [])]);
      }
    });

  it('批量接口以纯文本表示不存在，单条响应的 ID 不符时保留占位', async () => {
    reply({ success: true, data: { items } });
    fetchMock.mockResolvedValueOnce(new Response('Invalid URL (POST /api/token/batch/keys)'));
    reply({ success: true, data: { id: 2, key: 'unrelated-fixture' } });
    expect(await sync()).toEqual({ masked: [true, true, true], complete: false });
    expect(routes()).toEqual([list, batch, 'POST /api/token/1/key']);
  });

  it('单条读取在第二页失败，第三页保留打码值，不再探测补全接口', async () => {
    const page = (index: number) => reply({ success: true, data: { page: index, page_size: 1, total: 3, items: [items[index - 1]] } });
    page(1);
    reply(missing, 404);
    reply(revealed(1));
    page(2);
    reply(missing, 429);
    page(3);
    expect(await sync()).toEqual({ masked: [false, true, true], complete: false });
    expect(routes()).toEqual([list, batch, 'POST /api/token/1/key', 'GET /api/token/?p=2&size=100',
      'POST /api/token/2/key', 'GET /api/token/?p=3&size=100']);
  });

  it('取消后不读取下一条，不把迟到的明文交给换绑操作', async () => {
    const controller = new AbortController();
    const onApiTokens = vi.fn();
    reply({ success: true, data: { id: 42 } });
    reply({ success: true, data: { items } });
    reply(missing, 404);
    const pending = deferNextFetch();
    const verification = new NewApiAdapter().verifyToken(origin, token, 42, { signal: controller.signal, onApiTokens });
    await pending.started;
    controller.abort(new Error('cancelled'));
    pending.respond(Response.json(revealed(1)));
    await expect(verification).rejects.toThrow('cancelled');
    expect(routes()).toEqual(['GET /api/user/self', list, batch, 'POST /api/token/1/key']);
    expect(fetchMock.mock.calls.every(([, init]) => init.signal === controller.signal)).toBe(true);
    expect(onApiTokens).not.toHaveBeenCalled();
  });
});
