import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  CORBEL_PALETTE_STORAGE_KEY,
  LEGACY_THEME_STORAGE_KEY,
  THEME_MODE_STORAGE_KEY,
} from '../../../appLocalState';
import {
  DEFAULT_PALETTE,
  THEME_PALETTES,
  type ThemePaletteId,
} from '@/state/theme';

export type ThemeMode = 'light' | 'dark' | 'system';
type Preferences = {
  mode: ThemeMode;
  dark: boolean;
  palette: ThemePaletteId;
  setMode: (mode: ThemeMode) => void;
  setDark: (dark: boolean) => void;
  setPalette: (palette: ThemePaletteId) => void;
};
const ThemeContext = createContext<Preferences | null>(null);

export function readThemePreferences(
  storage: Pick<Storage, 'getItem'> | null = typeof localStorage === 'undefined'
    ? null
    : localStorage,
) {
  const savedMode =
    storage?.getItem(THEME_MODE_STORAGE_KEY) ??
    storage?.getItem(LEGACY_THEME_STORAGE_KEY);
  const mode: ThemeMode =
    savedMode === 'light' || savedMode === 'dark' ? savedMode : 'system';
  const savedPalette = storage?.getItem(CORBEL_PALETTE_STORAGE_KEY);
  const palette =
    THEME_PALETTES.find((entry) => entry.id === savedPalette)?.id ??
    DEFAULT_PALETTE;
  return { mode, palette };
}

export function ThemePreferencesProvider({
  children,
}: {
  children: ReactNode;
}) {
  const [preferences, setPreferences] = useState(readThemePreferences);
  const [systemDark, setSystemDark] = useState(
    () =>
      typeof window !== 'undefined' &&
      !!window.matchMedia?.('(prefers-color-scheme: dark)').matches,
  );
  const dark =
    preferences.mode === 'dark' ||
    (preferences.mode === 'system' && systemDark);
  useEffect(() => {
    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!media) return;
    const update = () => setSystemDark(media.matches);
    update();
    media.addEventListener('change', update);
    return () => media.removeEventListener('change', update);
  }, []);
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    document.documentElement.classList.toggle('light', !dark);
    document.documentElement.setAttribute(
      'data-theme',
      dark ? 'dark' : 'light',
    );
    document.documentElement.setAttribute('data-palette', preferences.palette);
  }, [dark, preferences.palette]);
  const setMode = useCallback((mode: ThemeMode) => {
    localStorage.setItem(THEME_MODE_STORAGE_KEY, mode);
    setPreferences((previous) => ({ ...previous, mode }));
  }, []);
  const setPalette = useCallback((palette: ThemePaletteId) => {
    localStorage.setItem(CORBEL_PALETTE_STORAGE_KEY, palette);
    setPreferences((previous) => ({ ...previous, palette }));
  }, []);
  const setDark = useCallback(
    (next: boolean) => setMode(next ? 'dark' : 'light'),
    [setMode],
  );
  const value = useMemo(
    () => ({ ...preferences, dark, setMode, setDark, setPalette }),
    [preferences, dark, setMode, setDark, setPalette],
  );
  return (
    <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
  );
}

export function useThemePreferences(): Preferences {
  const value = useContext(ThemeContext);
  if (!value) throw new Error('ThemePreferencesProvider is missing');
  return value;
}
