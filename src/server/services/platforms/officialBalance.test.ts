import '../../test-fixtures/isolatedDb.js';
import { describe, expect, it, vi } from 'vitest';
import { config } from '../../config.js';
import { ClaudeAdapter } from './claude.js';
import { OpenAiAdapter } from './openai.js';

const fetch = vi.hoisted(() => vi.fn());
vi.mock('undici', async (importOriginal) => ({ ...await importOriginal<typeof import('undici')>(), fetch }));

const deepseek = 'https://api.deepseek.com/v1';
const row = { currency: 'CNY', total_balance: '14.50', granted_balance: '2.50', topped_up_balance: '12' };
const deep = { is_available: false, balance_infos: [row] };
const data = { available_balance: 7.25, voucher_balance: 7.25, cash_balance: -2 };
const kimi = { code: 0, data, scode: '0x0', status: true };
const key = 'example-balance-key';
const openai = new OpenAiAdapter();
const claude = new ClaudeAdapter();

describe('官方 API Key 余额', () => {
  it.each([
    'http://api.deepseek.com', 'api.deepseek.com', 'https://api.deepseek.com.example.test',
    'https://extra.api.moonshot.ai', 'https://api.moonshot.cn@example.test',
    'https://example.test/api.deepseek.com', 'https://example.test?q=api.moonshot.cn',
    'https://api.moonshot.cn:8443', 'https://user@api.moonshot.cn', 'not a url',
  ])('不向非官方入口 %s 发起请求', async (url) => {
    fetch.mockClear();
    await expect(openai.getBalance(url, key)).resolves.toEqual({ balance: 0, quota: 0, used: 0 });
    expect(fetch).not.toHaveBeenCalled();
  });

  it('官方余额接口返回重定向时终止请求', async () => {
    const undici = await vi.importActual<typeof import('undici')>('undici');
    const agent = new undici.MockAgent();
    agent.disableNetConnect();
    agent.get('https://api.deepseek.com').intercept({ path: '/user/balance' })
      .reply(302, '', { headers: { location: 'https://other.example.test/' } });
    agent.get('https://other.example.test').intercept({ path: '/' }).reply(200, deep);
    fetch.mockImplementationOnce((url, init) => undici.fetch(url, { ...init, dispatcher: agent }));
    try {
      await expect(openai.getBalance(deepseek, key)).rejects.toThrow(/余额/);
      expect(agent.pendingInterceptors().map((entry) => entry.origin)).toEqual(['https://other.example.test']);
    } finally {
      await agent.close();
    }
  });

  it('按官方主机固定路径查询，只折算人民币，双币种合计不再加赠金', async () => {
    config.balanceCnyPerUsd = 7.25;
    fetch.mockResolvedValueOnce(Response.json({ ...deep, balance_infos: [row, { ...row, currency: 'USD', total_balance: '-3.5' }] }));
    expect(await claude.getBalance('https://API.DEEPSEEK.COM/anthropic?a=1', key)).toMatchObject({
      balance: -1.5, currency: 'USD', used: null, quota: null, balanceConversion: { cny: 14.5, usd: -3.5, cnyPerUsd: 7.25 },
    });
    expect(fetch).toHaveBeenCalledWith('https://api.deepseek.com/user/balance', expect.objectContaining({
      method: 'GET', redirect: 'error', signal: expect.any(AbortSignal), headers: expect.objectContaining({ Authorization: 'Bearer ' + key }),
    }));
    fetch.mockResolvedValueOnce(Response.json({ ...deep, balance_infos: [{ ...row, currency: 'USD' }] }));
    expect(await openai.getBalance(deepseek, key)).toEqual({ balance: 14.5, currency: 'USD', used: null, quota: null });
  });

  it.each([['cn', 1], ['ai', 7.25]] as const)('Kimi %s 站按可用余额计，不用现金和代金券推算', async (host, balance) => {
    config.balanceCnyPerUsd = 7.25;
    fetch.mockResolvedValueOnce(Response.json(kimi));
    const result = await openai.getBalance(`https://api.moonshot.${host}/v1`, key);
    expect(result).toMatchObject({ balance, currency: 'USD', used: null, quota: null });
    expect(result.balanceConversion).toEqual(host === 'cn' ? { cny: 7.25, cnyPerUsd: 7.25 } : undefined);
    expect(fetch).toHaveBeenLastCalledWith(`https://api.moonshot.${host}/v1/users/me/balance`, expect.anything());
  });

  it.each([
    {}, { ...deep, is_available: undefined }, { ...deep, balance_infos: [] },
    { ...deep, error: { message: 'error' } }, { ...deep, code: '1' }, { ...deep, balance_infos: [row, row] },
    ...[{ currency: 'EUR' }, { total_balance: '' }, { total_balance: '0x10' }, { total_balance: '1 USD' },
      { total_balance: 'Infinity' }, { total_balance: 1 }, { granted_balance: null }, { topped_up_balance: undefined }]
      .map((invalid) => ({ ...deep, balance_infos: [{ ...row, currency: 'USD' }, { ...row, ...invalid }] })),
  ])('拒绝异常或部分有效的 DeepSeek 余额 %#', async (body) => {
    fetch.mockResolvedValueOnce(Response.json(body));
    await expect(openai.getBalance(deepseek, key)).rejects.toThrow(/余额|币种/);
  });

  it.each([
    { ...kimi, code: 1 }, { ...kimi, status: false }, { ...kimi, scode: undefined }, { data },
    { ...kimi, currency: 'EUR' }, { ...kimi, data: null }, ...[{ currency: 'USD' }, { available_balance: null }, { available_balance: '0' },
      { cash_balance: undefined }, { voucher_balance: -1 }].map((invalid) => ({ ...kimi, data: { ...data, ...invalid } })),
  ])('拒绝异常或缺少字段的 Kimi 余额 %#', async (body) => {
    fetch.mockResolvedValueOnce(Response.json(body));
    await expect(claude.getBalance('https://api.moonshot.cn/anthropic', key)).rejects.toThrow(/余额/);
  });
});
