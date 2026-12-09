import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { antigravityOauthProvider } from './antigravityProvider.js';
import { claudeOauthProvider } from './claudeProvider.js';
import { geminiCliOauthProvider } from './geminiCliProvider.js';

vi.mock('../siteProxy.js', () => ({
  withExplicitProxyRequestInit: (_proxy: unknown, init: RequestInit) => init,
}));

const expiry = '2030-01-02T03:04:05Z';
const now = Date.parse('2026-01-01T00:00:00Z');

describe('OAuth provider 刷新的过期时间', () => {
  beforeEach(() => {
    fetchMock.mockReset();
  });

  afterEach(() => vi.restoreAllMocks());

  it.each([
    [antigravityOauthProvider, ' 12s', now + 12_000],
    [geminiCliOauthProvider, 0.5, now],
    [claudeOauthProvider, 1.9, now + 1_000],
    [antigravityOauthProvider, 'invalid', Date.parse(expiry)],
    [geminiCliOauthProvider, 0, Date.parse(expiry)],
    [claudeOauthProvider, 0, undefined],
  ] as const)('$0.metadata.provider 的 expires_in 为 $1 时遵守既有优先级', async (provider, expiresIn, expected) => {
    vi.spyOn(Date, 'now').mockReturnValue(now);
    fetchMock.mockResolvedValueOnce(Response.json({ access_token: 'fixture', expires_in: expiresIn, expiry }));
    if (provider === geminiCliOauthProvider) {
      fetchMock.mockResolvedValueOnce(Response.json({ state: 'ENABLED' }));
    }
    if (provider !== claudeOauthProvider) {
      fetchMock.mockResolvedValueOnce(Response.json({ email: 'fixture@example.com' }));
    }
    const result = await provider.refreshAccessToken({ refreshToken: 'fixture', oauth: { projectId: 'project' } });
    expect(result.tokenExpiresAt).toBe(expected);
  });
});
