import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider, tr, useI18n } from './i18n.js';

function LanguageProbe() {
  const { language, toggleLanguage, t } = useI18n();
  return <button data-language={language} data-runtime={tr('登录')} onClick={toggleLanguage}>{t('登录')}</button>;
}

describe('管理端默认语言与偏好', () => {
  let root: ReactTestRenderer | undefined;
  let stored: Map<string, string>;
  const setAttribute = vi.fn();

  beforeEach(() => {
    stored = new Map();
    setAttribute.mockClear();
    vi.stubGlobal('navigator', { language: 'en-US' });
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => stored.set(key, value),
    });
    vi.stubGlobal('document', { body: null, documentElement: { setAttribute } });
  });

  afterEach(() => {
    act(() => root?.unmount());
    root = undefined;
    vi.unstubAllGlobals();
  });

  const mount = () => act(() => { root = create(<I18nProvider><LanguageProbe /></I18nProvider>); });
  const button = () => root!.root.findByType('button');

  it.each([
    ['zh-CN', undefined, 'zh', '登录'],
    ['zh-TW', undefined, 'zh', '登录'],
    ['ZH', 'invalid', 'zh', '登录'],
    ['en-US', undefined, 'en', 'Sign In'],
    ['ja-JP', 'invalid', 'en', 'Sign In'],
  ])('浏览器语言为 %s、偏好为 %s 时默认 %s', (browserLanguage, preference, language, label) => {
    vi.stubGlobal('navigator', { language: browserLanguage });
    if (preference) stored.set('app_language', preference);
    mount();
    expect(button().props['data-language']).toBe(language);
    expect(button().props['data-runtime']).toBe(label);
    expect(button().children).toEqual([label]);
    expect(setAttribute).toHaveBeenLastCalledWith('lang', language === 'zh' ? 'zh-CN' : 'en');
  });

  it.each([['zh', 'en-US'], ['en', 'zh-CN']])('已保存 %s 时不受浏览器语言 %s 影响', (preference, browserLanguage) => {
    vi.stubGlobal('navigator', { language: browserLanguage });
    stored.set('app_language', preference);
    mount();
    expect(button().props['data-language']).toBe(preference);
    expect(setAttribute).toHaveBeenLastCalledWith('lang', preference === 'zh' ? 'zh-CN' : 'en');
  });

  it('手动切换中文后再次打开仍为中文，也可切回英文', () => {
    mount();
    act(() => button().props.onClick());
    expect(stored.get('app_language')).toBe('zh');
    expect(button().children).toEqual(['登录']);
    act(() => root!.unmount());
    mount();
    expect(button().props['data-language']).toBe('zh');
    act(() => button().props.onClick());
    expect(stored.get('app_language')).toBe('en');
    expect(button().children).toEqual(['Sign In']);
  });
});
