import { describe, expect, it } from 'vitest';
import { readThemePreferences } from './ThemePreferences';

describe('Corbel preferences', () => {
  it.each(['mono', 'pastel', 'ocean', 'sage'])(
    'restores the %s palette and system theme',
    (palette) => {
      const values = new Map([
        ['metapi:corbel:palette', palette],
        ['theme_mode', 'system'],
      ]);
      expect(
        readThemePreferences({ getItem: (key) => values.get(key) ?? null }),
      ).toEqual({ mode: 'system', palette });
    },
  );
  it('rejects unknown values and migrates the existing theme key', () => {
    expect(readThemePreferences({ getItem: () => 'invalid' })).toEqual({
      mode: 'system',
      palette: 'mono',
    });
    expect(
      readThemePreferences({
        getItem: (key) => (key === 'theme' ? 'dark' : null),
      }),
    ).toEqual({ mode: 'dark', palette: 'mono' });
  });
});
