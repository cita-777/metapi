import { resolveStorage, type RemovableStorage } from './browser.js';
import { clearAuthSession } from './authSession.js';

export const THEME_MODE_STORAGE_KEY = 'theme_mode';
export const LEGACY_THEME_STORAGE_KEY = 'theme';
export const USER_PROFILE_STORAGE_KEY = 'user_profile';
export const FIRST_USE_DOC_REMINDER_KEY = 'metapi_first_use_docs_reminder_seen_v1';
export const SITES_ENABLED_ONLY_STORAGE_KEY = 'metapi:sites:enabled-only';
export const ACCOUNTS_ENABLED_ONLY_STORAGE_KEY = 'metapi:accounts:enabled-only';
export const CORBEL_PALETTE_STORAGE_KEY = 'metapi:corbel:palette';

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
}
