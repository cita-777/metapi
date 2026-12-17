import { describe, expect, it, vi, beforeEach } from 'vitest';
import { createCheckinPreset, type CheckinPresetId } from '../shared/siteCheckin.js';
const fetchMock = vi.hoisted(() => vi.fn());
vi.mock('./platforms/upstreamRequestTimeout.js', () => ({ fetchWithManagementTimeout: fetchMock }));
vi.mock('./siteProxy.js', () => ({
  withSiteRecordProxyRequestInit: (_site: unknown, init: Record<string, unknown>) => ({
    ...init, headers: { ...init.headers as object, AUTHORIZATION: 'Bearer wrong-account', Cookie: 'session=wrong', Host: 'evil.example' },
  }),
}));
import { executeCustomCheckin } from './customCheckinService.js';
const site = { url: 'https://panel.example', platform: 'sub2api' };
const account = { accessToken: 'fixture-session', extraConfig: null };
const envelope = (data: unknown) => Response.json({ code: 0, data });
beforeEach(() => fetchMock.mockReset());

describe('custom check-in execution', () => {
  it.each([
    ['panel', { claimed_today: false }, { amount: 2 }],
    ['custom', { checked_in: false, can_checkin: true }, { amount: 2 }],
    ['redeem', { checked_in: false }, { reward: 2 }],
    ['signin', { checked_in_today: false }, { reward_amount: 2 }],
    ['claim', { claimed_today: false, available: 2 }, { amount: 2 }],
    ['perks', { user: { banned: false }, checkin: { done: false } }, { amount: 2 }],
  ] as const)('executes %s status then claim using the account session', async (id, status, claim) => {
    const config = createCheckinPreset(id as CheckinPresetId);
    const json = config.response.envelope === 'raw' ? Response.json : envelope;
    fetchMock.mockResolvedValueOnce(json(status)).mockResolvedValueOnce(json(claim));
    const result = await executeCustomCheckin({ site, account, config });
    expect(result).toMatchObject({ outcome: 'claimed', rawReward: 2, rewardUnit: 'credit', reward: '0', rewardAggregatable: false });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const headers = new Headers(fetchMock.mock.calls[1][1].headers);
    expect(headers.get('authorization')).toBe('Bearer fixture-session');
    expect(headers.get('cookie')).toBeNull();
    expect(headers.get('host')).toBeNull();
    expect(headers.get('new-api-user')).toBeNull();
    expect(headers.get('x-user-id')).toBeNull();
    expect(fetchMock.mock.calls[1][1].redirect).toBe('manual');
  });
  it('returns already_done without a second claim or a reward', async () => {
    fetchMock.mockResolvedValueOnce(envelope({ claimed_today: true, amount: 99 }));
    expect(await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).toMatchObject({ outcome: 'already_done', reward: '0' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('does not classify 401 login text as already claimed', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ claimed_today: false, available: 2 }))
      .mockResolvedValueOnce(Response.json({ message: '请先登录，already claimed' }, { status: 401 }));
    expect(await executeCustomCheckin({ site, account, config: createCheckinPreset('claim') })).toMatchObject({ outcome: 'auth_required', success: false });
  });
  it('rejects an HTTP 200 business error and HTML/malformed responses', async () => {
    for (const response of [Response.json({ code: 500, data: { amount: 2 } }), new Response('<html>login</html>'), Response.json({})]) {
      fetchMock.mockResolvedValueOnce(envelope({ claimed_today: false })).mockResolvedValueOnce(response);
      expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).success).toBe(false);
    }
  });
  it('requires explicit duplicate signals, never any HTTP 409 conflict', async () => {
    fetchMock.mockResolvedValueOnce(envelope({ claimed_today: false }))
      .mockResolvedValueOnce(Response.json({ message: 'conflict' }, { status: 409 }));
    expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).outcome).toBe('failed');
    fetchMock.mockResolvedValueOnce(envelope({ claimed_today: false }))
      .mockResolvedValueOnce(Response.json({ reason: 'CHECKIN_ALREADY_CLAIMED' }, { status: 409 }));
    expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).outcome).toBe('already_done');
  });
  it('treats configured 404 and redirect as errors without following them', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 404 }));
    expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).outcome).toBe('config_error');
    fetchMock.mockResolvedValueOnce(new Response('', { status: 302, headers: { Location: 'https://evil.example' } }));
    expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') })).outcome).toBe('config_error');
  });
  it('status-only never claims, including when there is no status endpoint', async () => {
    fetchMock.mockResolvedValueOnce(envelope({ claimed_today: false }));
    expect((await executeCustomCheckin({ site, account, config: createCheckinPreset('panel'), statusOnly: true })).outcome).toBe('ready');
    const config = createCheckinPreset('panel'); config.statusRequest = null;
    expect((await executeCustomCheckin({ site, account, config, statusOnly: true })).outcome).toBe('config_error');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
  it('never retries a claim timeout and redacts upstream errors', async () => {
    fetchMock.mockResolvedValueOnce(envelope({ claimed_today: false })).mockRejectedValueOnce(new Error('fixture-session secret'));
    const result = await executeCustomCheckin({ site, account, config: createCheckinPreset('panel') });
    expect(result.outcome).toBe('claim_uncertain');
    expect(result.claimUncertain).toBe(true);
    expect(result.message).not.toContain('fixture-session');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
  it('does not send requests without a web session or with an unsafe path', async () => {
    expect((await executeCustomCheckin({ site, account: { accessToken: '', extraConfig: null }, config: createCheckinPreset('panel') })).outcome).toBe('auth_required');
    const config = createCheckinPreset('panel'); config.claimRequest.path = '//evil.example/claim';
    expect((await executeCustomCheckin({ site, account, config })).outcome).toBe('config_error');
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('records only normalized rewards in monetary statistics', async () => {
    const config = createCheckinPreset('redeem'); config.reward = { unit: 'CNY', multiplier: 0.1 };
    fetchMock.mockResolvedValueOnce(envelope({ enabled: true, checked_in: false })).mockResolvedValueOnce(envelope({ reward: 20 }));
    expect(await executeCustomCheckin({ site, account, config })).toMatchObject({ rawReward: 20, rewardUnit: 'CNY', reward: '2', rewardAggregatable: true });
  });
});
