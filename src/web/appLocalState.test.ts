import { afterEach, describe, expect, it, vi } from 'vitest';
import { clearAppInstallationState, CORBEL_PALETTE_STORAGE_KEY, readDashboardChartsOpen, saveDashboardChartsOpen, THEME_MODE_STORAGE_KEY } from './appLocalState';

describe('installation preferences', () => {
  it('clears Corbel preferences and auth while retaining unrelated local storage', () => {
    const values = new Map([['auth_token', 'private'], ['auth_token_expires_at', '123'], [CORBEL_PALETTE_STORAGE_KEY, 'ocean'], [THEME_MODE_STORAGE_KEY, 'system'], ['other-app', 'keep']]);
    clearAppInstallationState({ getItem: (key) => values.get(key) ?? null, setItem: (key, value) => { values.set(key, value); }, removeItem: (key) => { values.delete(key); } });
    expect([...values]).toEqual([['other-app', 'keep']]);
  });

  describe('仪表盘的图表是否展开', () => {
    afterEach(() => vi.unstubAllGlobals());

    it('默认收起，记住展开，收起或清除本机设置后恢复默认', () => {
      const values = new Map<string, string>();
      vi.stubGlobal('localStorage', {
        getItem: (key: string) => values.get(key) ?? null,
        setItem: (key: string, value: string) => void values.set(key, value),
        removeItem: (key: string) => void values.delete(key),
      });
      expect(readDashboardChartsOpen()).toBe(false);
      saveDashboardChartsOpen(true);
      expect(readDashboardChartsOpen()).toBe(true);
      saveDashboardChartsOpen(false);
      expect([...values]).toEqual([]);
      saveDashboardChartsOpen(true);
      clearAppInstallationState();
      expect(readDashboardChartsOpen()).toBe(false);
    });
  });
});
