// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider, useI18n } from '../../i18n';
import { CorbelRiseTitle, CorbelOdometer, CorbelSegmented } from './corbel-dashboard';

declare const jsdom: { window: Window };

function Harness() {
  const { toggleLanguage } = useI18n();
  return <><button onClick={toggleLanguage}>toggle</button><CorbelRiseTitle text="关于 Metapi" /><p data-testid="split-label" title="重试失败项（0）">重试失败项（{0}）</p></>;
}

describe('逐字动画标题的语言切换', () => {
  let host: HTMLDivElement;
  let root: Root;
  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.stubGlobal('localStorage', jsdom.window.localStorage);
    localStorage.setItem('app_language', 'en');
    host = document.createElement('div');
    document.body.append(host);
    root = createRoot(host);
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    host.remove();
    localStorage.clear();
    vi.unstubAllGlobals();
  });
  it('整句翻译后拆字，DOM 翻译器不再改写动画字符', async () => {
    await act(async () => root.render(<I18nProvider><Harness /></I18nProvider>));
    expect(host.querySelector('h1')?.textContent).toBe('AboutMetapi');
    expect(host.querySelector('h1')?.getAttribute('aria-label')).toBe('About Metapi');
    await act(async () => host.querySelector('button')!.click());
    expect(host.querySelector('h1')?.textContent).toBe('关于Metapi');
    expect(host.querySelector('h1')?.getAttribute('aria-label')).toBe('关于 Metapi');
    expect(host.querySelector('[data-testid=split-label]')?.textContent).toBe('重试失败项（0）');
    expect(host.querySelector('[data-testid=split-label]')?.getAttribute('title')).toBe('重试失败项（0）');
    await act(async () => host.querySelector('button')!.click());
    expect(host.querySelector('h1')?.textContent).toBe('AboutMetapi');
    expect(host.textContent).not.toContain('Untranslated');
    expect(host.querySelector('[data-testid=split-label]')?.textContent).toBe('Retry failed accounts (0)');
  });
  it('未知数字整词翻译，紧凑徽标有完整计数提示且自定义名称不变', async () => {
    await act(async () => root.render(<I18nProvider><CorbelOdometer value="未知" /><CorbelSegmented items={[{ id: 'all', label: '全部渠道' }]} value="all" onChange={() => {}} label="接入渠道筛选" counts={{ all: 15916 }} /><span translate="no" title="自定义站点">自定义站点</span></I18nProvider>));
    expect(host.textContent).toContain('Unknown');
    expect(host.textContent).not.toContain('Untranslated');
    expect(host.querySelector('[title="15,916"]')?.textContent).toBe('15.9K');
    expect(host.querySelector('[title="自定义站点"]')?.textContent).toBe('自定义站点');
  });

});
