import { resolveStorage, type RemovableStorage } from './browser.js';
import { clearAuthSession } from './authSession.js';

const preferences = {
  language: 'app_language',
  theme: 'theme_mode',
  legacyTheme: 'theme',
  palette: 'metapi:corbel:palette',
  charts: 'metapi:dashboard:charts',
  sidebar: 'metapi:sidebar',
};

export function readPreference(
  name: keyof typeof preferences,
  storage: Pick<Storage, 'getItem'> | null = resolveStorage<Storage>(),
) {
  try {
    return storage?.getItem(preferences[name]) ?? null;
  } catch {
    return null;
  }
}

export function savePreference(name: keyof typeof preferences, value: string | null): void {
  const storage = resolveStorage<Storage>();
  try {
    if (value === null) storage?.removeItem(preferences[name]);
    else storage?.setItem(preferences[name], value);
  } catch {
    // 偏好无法持久化时，仍允许用户在本页切换。
  }
}

/** 导航是展开还是只剩图标。没有选过时看窗口够不够宽。 */
export function readSidebarOpen(): boolean {
  const saved = readPreference('sidebar');
  if (saved === 'open' || saved === 'rail') return saved === 'open';
  return typeof window === 'undefined' || !window.matchMedia?.('(max-width: 1099px)').matches;
}

export function saveSidebarOpen(open: boolean): void {
  savePreference('sidebar', open ? 'open' : 'rail');
}

/** 仪表盘的“更多图表”是否展开。 */
export function readDashboardChartsOpen(): boolean {
  return readPreference('charts') === 'open';
}

export function saveDashboardChartsOpen(open: boolean): void {
  savePreference('charts', open ? 'open' : null);
}

export function clearAppInstallationState(storage?: RemovableStorage | null): void {
  const target = resolveStorage(storage);
  if (!target) return;
  clearAuthSession(target);
  for (const key of [
    preferences.theme, preferences.legacyTheme, preferences.palette, preferences.charts, preferences.sidebar,
    'user_profile', 'metapi_first_use_docs_reminder_seen_v1', 'metapi:sites:enabled-only', 'metapi:accounts:enabled-only',
  ]) target.removeItem(key);
}
