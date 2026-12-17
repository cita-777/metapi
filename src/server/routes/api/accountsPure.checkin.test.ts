import { describe, expect, it } from 'vitest';
import { buildCapabilitiesForAccount } from './accountsPure.js';
import { createCheckinPreset } from '../../shared/siteCheckin.js';

const account = (overrides: Record<string, unknown> = {}) => ({
  id: 1,
  siteId: 1,
  username: 'user',
  accessToken: 'session-token',
  apiToken: null,
  checkinEnabled: true,
  extraConfig: JSON.stringify({ credentialMode: 'session' }),
  ...overrides,
}) as any;

describe('account check-in capability', () => {
  it('does not offer check-in for sub2api sites without a custom config', () => {
    const capabilities = buildCapabilitiesForAccount(account(), {
      platform: 'sub2api',
      checkinConfig: null,
    } as any);
    expect(capabilities.canCheckin).toBe(false);
    expect(capabilities.customCheckin).toBe(false);
  });

  it('offers check-in for sub2api once a custom config exists', () => {
    const capabilities = buildCapabilitiesForAccount(account(), {
      platform: 'sub2api',
      checkinConfig: JSON.stringify(createCheckinPreset('claim')),
    } as any);
    expect(capabilities.canCheckin).toBe(true);
    expect(capabilities.customCheckin).toBe(true);
  });

  it('keeps native check-in for platforms that support it', () => {
    const capabilities = buildCapabilitiesForAccount(account(), {
      platform: 'new-api',
      checkinConfig: null,
    } as any);
    expect(capabilities.canCheckin).toBe(true);
    expect(capabilities.customCheckin).toBe(false);
  });
});
