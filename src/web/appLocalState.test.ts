import { describe, expect, it } from 'vitest';
import { clearAppInstallationState, CORBEL_PALETTE_STORAGE_KEY, THEME_MODE_STORAGE_KEY } from './appLocalState';

describe('installation preferences', () => {
  it('clears Corbel preferences and auth while retaining unrelated local storage', () => {
    const values = new Map([['auth_token', 'private'], ['auth_token_expires_at', '123'], [CORBEL_PALETTE_STORAGE_KEY, 'ocean'], [THEME_MODE_STORAGE_KEY, 'system'], ['other-app', 'keep']]);
    clearAppInstallationState({ getItem: (key) => values.get(key) ?? null, setItem: (key, value) => { values.set(key, value); }, removeItem: (key) => { values.delete(key); } });
    expect([...values]).toEqual([['other-app', 'keep']]);
  });
});
