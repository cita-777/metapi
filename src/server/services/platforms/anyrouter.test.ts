import { describe, expect, it, vi } from 'vitest';
import { AnyRouterAdapter, isAnyRouterPersonalToken } from './anyrouter.js';

const url = 'https://anyrouter.top';
const token = 'nap_' + 'fixture';
const profile = { success: true, data: { id: 7, username: 'fixture', quota: 500_000 } };

function fixture(...responses: unknown[]) {
  const adapter = new AnyRouterAdapter();
  const request = vi.fn(async () => responses.shift());
  Object.defineProperty(adapter, 'fetchJson', { value: request });
  return { adapter, request };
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
