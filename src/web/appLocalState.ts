import { resolveStorage, type RemovableStorage } from './browser.js';
import { clearAuthSession } from './authSession.js';

export const THEME_MODE_STORAGE_KEY = 'theme_mode';
export const LEGACY_THEME_STORAGE_KEY = 'theme';
export const USER_PROFILE_STORAGE_KEY = 'user_profile';
export const FIRST_USE_DOC_REMINDER_KEY = 'metapi_first_use_docs_reminder_seen_v1';
export const SITES_ENABLED_ONLY_STORAGE_KEY = 'metapi:sites:enabled-only';
export const ACCOUNTS_ENABLED_ONLY_STORAGE_KEY = 'metapi:accounts:enabled-only';
export const CORBEL_PALETTE_STORAGE_KEY = 'metapi:corbel:palette';
export const DASHBOARD_CHARTS_STORAGE_KEY = 'metapi:dashboard:charts';
export const SIDEBAR_STORAGE_KEY = 'metapi:sidebar';

/** 导航是展开还是只剩图标。没有选过时看窗口够不够宽。 */
export function readSidebarOpen(): boolean {
  const saved = resolveStorage<Storage>()?.getItem(SIDEBAR_STORAGE_KEY);
  if (saved === 'open' || saved === 'rail') return saved === 'open';
  return typeof window === 'undefined' || !window.matchMedia?.('(max-width: 1099px)').matches;
}

export function saveSidebarOpen(open: boolean): void {
  resolveStorage<Storage>()?.setItem(SIDEBAR_STORAGE_KEY, open ? 'open' : 'rail');
}

/** 仪表盘的“更多图表”是否展开。 */
export function readDashboardChartsOpen(): boolean {
  return resolveStorage<Storage>()?.getItem(DASHBOARD_CHARTS_STORAGE_KEY) === 'open';
}

export function saveDashboardChartsOpen(open: boolean): void {
  const storage = resolveStorage<Storage>();
  if (open) storage?.setItem(DASHBOARD_CHARTS_STORAGE_KEY, 'open');
  else storage?.removeItem(DASHBOARD_CHARTS_STORAGE_KEY);
}

export function clearAppInstallationState(storage?: RemovableStorage | null): void {
  const target = resolveStorage(storage);
  if (!target) return;
  clearAuthSession(target);
  target.removeItem(THEME_MODE_STORAGE_KEY);
  target.removeItem(LEGACY_THEME_STORAGE_KEY);
  target.removeItem(USER_PROFILE_STORAGE_KEY);
  target.removeItem(FIRST_USE_DOC_REMINDER_KEY);
  target.removeItem(SITES_ENABLED_ONLY_STORAGE_KEY);
  target.removeItem(ACCOUNTS_ENABLED_ONLY_STORAGE_KEY);
  target.removeItem(CORBEL_PALETTE_STORAGE_KEY);
  target.removeItem(DASHBOARD_CHARTS_STORAGE_KEY);
  target.removeItem(SIDEBAR_STORAGE_KEY);
}
