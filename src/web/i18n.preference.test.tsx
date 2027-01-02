// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider, tr, useI18n } from './i18n.js';
import { resetBrowserStorage } from './test-utils/browserStorage.js';

function LanguageProbe() {
  const { toggleLanguage, t } = useI18n();
  return <button onClick={toggleLanguage}>{t('登录')}</button>;
}

describe('管理端默认语言与偏好', () => {
  beforeEach(() => resetBrowserStorage());
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  function mount(language: string) {
    vi.spyOn(navigator, 'language', 'get').mockReturnValue(language);
    return render(<I18nProvider><LanguageProbe /></I18nProvider>);
  }

  it.each([
    ['zh-CN', undefined, 'zh-CN', '登录'],
    ['zh-TW', undefined, 'zh-CN', '登录'],
    ['ZH', 'invalid', 'zh-CN', '登录'],
    ['en-US', undefined, 'en', 'Sign In'],
    ['ja-JP', 'invalid', 'en', 'Sign In'],
    ['en-US', 'zh', 'zh-CN', '登录'],
    ['zh-CN', 'en', 'en', 'Sign In'],
  ])('浏览器语言为 %s、偏好为 %s 时使用 %s', (browserLanguage, preference, language, label) => {
    if (preference) localStorage.setItem('app_language', preference);
    mount(browserLanguage);
    expect(document.documentElement.lang).toBe(language);
    expect(tr('登录')).toBe(label);
    expect(screen.getByRole('button', { name: label })).toBeDefined();
  });

  it('手动切换中文后再次打开仍为中文，也可切回英文', () => {
    const { unmount } = mount('en-US');
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    expect(localStorage.getItem('app_language')).toBe('zh');
    expect(screen.getByRole('button', { name: '登录' })).toBeDefined();
    unmount();
    mount('en-US');
    fireEvent.click(screen.getByRole('button', { name: '登录' }));
    expect(localStorage.getItem('app_language')).toBe('en');
    expect(screen.getByRole('button', { name: 'Sign In' })).toBeDefined();
  });

  it('拒绝读取和保存偏好时，按浏览器语言打开并允许本页切换', () => {
    const denied = () => { throw new DOMException('denied', 'SecurityError'); };
    vi.stubGlobal('localStorage', { getItem: denied, setItem: denied });
    mount('zh-CN');
    fireEvent.click(screen.getByRole('button', { name: '登录' }));
    expect(screen.getByRole('button', { name: 'Sign In' })).toBeDefined();
  });
});
