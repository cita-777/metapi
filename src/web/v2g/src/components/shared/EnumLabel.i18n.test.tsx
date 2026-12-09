// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider, useI18n } from '../../i18n';
import { EnumLabel, LogStatusBadge, ProviderLabel } from './EnumLabel';

declare const jsdom: { window: Window };

function Labels() {
  const { toggleLanguage } = useI18n();
  return <>
    <button onClick={toggleLanguage}>toggle</button>
    <div data-testid="statuses"><LogStatusBadge status="success" /><LogStatusBadge status="retried" /><LogStatusBadge status="failed" /><LogStatusBadge status="failed" terminationReason="client_abort" /></div>
    <div data-testid="access"><EnumLabel kind="accessType" value="account" /><EnumLabel kind="accessType" value="oauth" /></div>
    <div data-testid="scope"><EnumLabel kind="accessScope" value="all" /><EnumLabel kind="accessScope" value="account" /><EnumLabel kind="accessScope" value="oauth" /></div>
    <div data-testid="events"><EnumLabel kind="eventLevel" value="info" /><EnumLabel kind="eventLevel" value="warning" /><EnumLabel kind="eventLevel" value="error" /><EnumLabel kind="eventType" value="site_notice" /><EnumLabel kind="eventType" value="proxy" /></div>
    <div data-testid="provider"><ProviderLabel value="antigravity" /></div>
    <div data-testid="unknown"><EnumLabel kind="eventType" value="新事件_v3" /><ProviderLabel value="自定义_provider" /><LogStatusBadge status="future_status" /></div>
  </>;
}

describe('枚举标签语言往返与 DOM 翻译保护', () => {
  let container: HTMLDivElement;
  let root: Root;
  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.stubGlobal('localStorage', jsdom.window.localStorage);
    localStorage.clear();
    localStorage.setItem('app_language', 'en');
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('中英文都显示标签；重试用警告色；未知值免于二次翻译', async () => {
    await act(async () => root.render(<I18nProvider><Labels /></I18nProvider>));
    const texts = (id: string) => Array.from(container.querySelectorAll(`[data-testid="${id}"] > span`), (node) => node.textContent);
    for (const language of ['en', 'zh', 'en']) {
      if (language !== document.documentElement.lang) {
        await act(async () => container.querySelector('button')!.click());
      }
      expect(texts('statuses')).toEqual(language === 'en' ? ['Success', 'Retry', 'Failed', 'Client disconnected'] : ['成功', '重试', '失败', '客户端断开']);
      expect(texts('access')).toEqual(language === 'en' ? ['Account', 'OAuth'] : ['账号接入', 'OAuth 接入']);
      expect(texts('scope')).toEqual(language === 'en' ? ['All', 'Accounts', 'OAuth'] : ['全部渠道', '账号接入', 'OAuth 接入']);
      expect(texts('events')).toEqual(language === 'en' ? ['Info', 'Warning', 'Error', 'Site announcements', 'Proxy requests'] : ['信息', '警告', '错误', '站点公告', '代理请求']);
      expect(texts('provider')).toEqual(['Antigravity']);
      expect(texts('unknown')).toEqual(['新事件_v3', '自定义_provider', 'future_status']);
      expect(Array.from(container.querySelectorAll('[data-testid="unknown"] > span'), (node) => node.getAttribute('translate'))).toEqual(['no', 'no', 'no']);
      expect(Array.from(container.querySelectorAll('[data-testid="statuses"] > span'), (node) => node.getAttribute('data-variant'))).toEqual(['success', 'warning', 'destructive', 'secondary']);
      expect(container.textContent).not.toContain('Untranslated');
    }
  });
});
