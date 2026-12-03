import { describe, expect, it, vi } from 'vitest';
const mocks = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../db/index.js', () => ({ db: { select: () => ({ from: () => ({ where: () => ({ get: mocks.get }) }) }) }, schema: { settings: { key: 'key' } } }));
vi.mock('../db/upsertSetting.js', () => ({ upsertSetting: vi.fn() }));
import { loadUpdateCenterConfig } from './updateCenterConfigService.js';
describe('update center config roots', () => {
  it.each(['[]', 'true', '42', '"text"', 'null'])('falls back to legacy preferences for %s', async (value) => {
    mocks.get.mockResolvedValueOnce({ value }).mockResolvedValueOnce({ value: JSON.stringify({ enabled: true, channel: 'development', githubReleasesEnabled: true }) });
    expect(await loadUpdateCenterConfig()).toEqual({ enabled: false, channel: 'development', autoCheck: true });
  });
  it('keeps a valid v2 object authoritative', async () => {
    mocks.get.mockResolvedValueOnce({ value: JSON.stringify({ enabled: true, channel: 'stable', autoCheck: false }) });
    expect(await loadUpdateCenterConfig()).toEqual({ enabled: true, channel: 'stable', autoCheck: false });
  });
});
