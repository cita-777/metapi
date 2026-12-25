import { afterEach, describe, expect, it, vi } from 'vitest';
import * as transport from './newApiShield.js';
import { isTokenExpiredError } from '../alertRules.js';
import { AnyRouterAdapter, isAnyRouterPanelCredential, isAnyRouterPersonalToken } from './anyrouter.js';

const url = 'https://anyrouter.top';
const token = 'nap_' + 'fixture';
const profile = { success: true, data: { id: 7, username: 'fixture', quota: 500_000 } };

afterEach(() => { vi.restoreAllMocks(); });

function fixture(...responses: unknown[]) {
  const adapter = new AnyRouterAdapter();
  const request = vi.fn(async (_url: string, _options: unknown) => {
    const next = responses.shift();
    if (next instanceof Error) throw next;
    return next;
  });
  let readCount = 0;
  const read = vi.spyOn(transport, 'fetchJsonWithShieldCookieRetry').mockImplementation(
    async <T>(target: string, options?: unknown) => ({
      data: await request(target, options) as T, cookieHeader: `fixture=${++readCount}`,
    }),
  );
  const submit = vi.fn((target: string, options: unknown) => request(target, options));
  Object.defineProperty(adapter, 'fetchJson', { value: submit });
  return { adapter, request, read, submit };
}

describe('AnyRouter personal tokens', () => {
  it('limits panel handling to the official origin and token format', () => {
    expect(isAnyRouterPersonalToken(url + '/', token)).toBe(true);
    expect(isAnyRouterPersonalToken(url + '.example.org', token)).toBe(false);
    expect(isAnyRouterPersonalToken(url, 'model-key')).toBe(false);
  });

  it('verifies the profile without discovering keys or models', async () => {
    const { adapter, request } = fixture(profile);
    expect(await adapter.verifyToken(url, token)).toMatchObject({
      tokenType: 'session', platformUserId: 7, balance: { balance: 1 }, apiToken: null,
    });
    expect(await adapter.getModels(url, token)).toEqual([]);
    expect(await adapter.getApiTokens(url, token)).toEqual([]);
    expect(await adapter.getApiToken(url, token)).toBeNull();
    expect(request).toHaveBeenCalledTimes(1);
    expect(request).toHaveBeenCalledWith(url + '/api/user/self', expect.objectContaining({
      headers: { Authorization: 'Bearer ' + token }, redirect: 'error',
    }));
  });

  it('keeps personal credentials out of key management and scopes the site guard', async () => {
    const { adapter, request } = fixture();
    expect(isAnyRouterPanelCredential('anyrouter', url, token)).toBe(true);
    expect(isAnyRouterPanelCredential('new-api', url, token)).toBe(false);
    expect(isAnyRouterPanelCredential('anyrouter', url, 'model-key')).toBe(false);
    expect(await adapter.createApiToken(url, token, 7)).toBe(false);
    expect(await adapter.deleteApiToken(url, token, 'fixture-key', 7)).toBe(false);
    expect(request).toHaveBeenCalledTimes(0);
  });

  it('uses strict shared reads and retains only a safe expiry signal', async () => {
    const { adapter, read } = fixture(new Error('HTTP 401: private diagnostic'),
      { success: false, message: 'invalid access token: private diagnostic' });
    const message = await adapter.getBalance(url, token, 7).then(() => '', (error: Error) => error.message);
    expect(isTokenExpiredError({ message })).toBe(true);
    expect(message.includes('private diagnostic')).toBe(false);
    expect(read).toHaveBeenCalledWith(url + '/api/user/self', expect.objectContaining({ method: 'GET' }), { requireOk: true });
    const result = await adapter.checkin(url, token, 7);
    expect(result.success).toBe(false);
    expect(isTokenExpiredError({ message: result.message })).toBe(true);
    expect(result.message.includes('private diagnostic')).toBe(false);
  });

  it('does not retry an ambiguous claim through the read transport', async () => {
    const { adapter, request, submit } = fixture(profile, {
      success: true, data: { enabled: true, stats: { checked_in_today: false } },
    }, new Error('connection lost'));
    expect((await adapter.checkin(url, token, 7)).success).toBe(false);
    expect(request).toHaveBeenCalledTimes(3);
    expect(submit).toHaveBeenCalledTimes(1);
  });

  it('rejects mismatched identities before checking status', async () => {
    const { adapter, request } = fixture(profile);
    expect((await adapter.checkin(url, token, 8)).success).toBe(false);
    expect(request).toHaveBeenCalledTimes(1);
  });

  it('never submits a claim on ambiguous or disabled status', async () => {
    for (const data of [undefined, { enabled: true }, { enabled: false, stats: { checked_in_today: false } }]) {
      const { adapter, request } = fixture(profile, { success: true, data });
      expect((await adapter.checkin(url, token, 7)).success).toBe(false);
      expect(request).toHaveBeenCalledTimes(2);
    }
  });

  it('returns zero reward for a previously completed day', async () => {
    const { adapter, request } = fixture(profile, {
      success: true, data: { enabled: true, stats: { checked_in_today: true } },
    });
    expect(await adapter.checkin(url, token, 7)).toMatchObject({ success: true, reward: '0' });
    expect(request).toHaveBeenCalledTimes(2);
  });

  it('carries read cookies into a single claim and starts the next check-in clean', async () => {
    const status = { success: true, data: { enabled: true, stats: { checked_in_today: false } } };
    const { adapter, request, submit } = fixture(profile, status, { success: true }, profile, status, { success: true });
    await adapter.checkin(url, token, 7);
    await adapter.checkin(url, token, 7);
    const auth = { Authorization: 'Bearer ' + token };
    expect(request).toHaveBeenNthCalledWith(2, url + '/api/user/checkin',
      expect.objectContaining({ headers: { ...auth, Cookie: 'fixture=1' } }));
    expect(submit).toHaveBeenCalledTimes(2);
    expect(submit).toHaveBeenNthCalledWith(1, url + '/api/user/checkin',
      expect.objectContaining({ method: 'POST', headers: { ...auth, Cookie: 'fixture=2' } }));
    expect(request).toHaveBeenNthCalledWith(4, url + '/api/user/self',
      expect.objectContaining({ headers: auth }));
  });

  it('normalizes concurrent claims and manual checks without exposing upstream text', async () => {
    for (const [input, message, success] of [
      ['今天已经签到过啦', '今日已签到', true],
      ['Turnstile token 为空', '需要 Turnstile 验证', false],
      ['checkin endpoint not found', 'Check-in is not supported', false],
    ] as const) {
      const { adapter, submit } = fixture(profile, {
        success: true, data: { enabled: true, stats: { checked_in_today: false } },
      }, { success: false, message: input + ' private diagnostic' });
      expect(await adapter.checkin(url, token, 7)).toMatchObject({ success, message });
      expect(submit).toHaveBeenCalledTimes(1);
    }
  });

  it('claims once and requires upstream confirmation', async () => {
    for (const success of [true, false]) {
      const { adapter, request } = fixture(profile, {
        success: true, data: { enabled: true, stats: { checked_in_today: false } },
      }, { success, data: { quota_awarded: 250_000 } });
      const result = await adapter.checkin(url, token, 7);
      expect(result.success).toBe(success);
      expect(result.reward).toBe(success ? '0.5' : undefined);
      expect(request).toHaveBeenCalledTimes(3);
      expect(request).toHaveBeenNthCalledWith(2, url + '/api/user/checkin', expect.objectContaining({ method: 'GET' }));
      expect(request).toHaveBeenNthCalledWith(3, url + '/api/user/checkin', expect.objectContaining({ method: 'POST' }));
    }
  });
});
