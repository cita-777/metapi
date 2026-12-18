// @vitest-environment jsdom
import { StrictMode } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, type MarketplaceModel, type ModelsMarketplaceResponse } from '../../../../api';
import { I18nProvider, useI18n } from '../../i18n';
import { persistAuthSession } from '../../../../authSession';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { ModelPicker } from './ModelPicker';

vi.mock('./BrandAvatar', () => ({ BrandAvatar: () => null }));
const catalog: ModelsMarketplaceResponse = { models: [], meta: { refreshRequested: false, refreshQueued: false, refreshReused: false, refreshRunning: false, refreshJobId: null, includePricing: false } };
beforeEach(() => {
  // jsdom 不实现下拉选项高亮使用的 Web Animations API。
  Object.defineProperties(Element.prototype, {
    getAnimations: { configurable: true, value: () => [] },
    animate: { configurable: true, value: () => ({ cancel() {}, finish() {}, finished: Promise.resolve() }) },
  });
  vi.stubGlobal('SVGGeometryElement', class extends SVGElement {});
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => values.set(key, value), removeItem: (key: string) => values.delete(key) });
  persistAuthSession(undefined, 'test');
});
afterEach(() => {
  cleanup();
  Reflect.deleteProperty(Element.prototype, 'getAnimations');
  Reflect.deleteProperty(Element.prototype, 'animate');
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
function ParentCatalog() {
  const resource = useDomainResource(['models'], (signal) => api.getModelsMarketplace({ scope: 'known' }, { signal }));
  return <ModelPicker value="" onValueChange={() => {}} models={resource.data?.models ?? null} />;
}
it('reuses the parent catalog during initial loading, resolution and invalidation', async () => {
  let resolve!: (value: ModelsMarketplaceResponse) => void;
  const load = vi.spyOn(api, 'getModelsMarketplace').mockImplementation(() => new Promise((accept) => { resolve = accept; }));
  render(<StrictMode><I18nProvider><ParentCatalog /></I18nProvider></StrictMode>);
  expect(screen.getByRole('combobox', { name: 'Select Model' })).toBeTruthy();
  await waitFor(() => expect(load).toHaveBeenCalledTimes(1));
  await act(async () => resolve(catalog));
  expect(load).toHaveBeenCalledTimes(1);
  await act(async () => invalidateDomains(['models']));
  expect(load).toHaveBeenCalledTimes(2);
});
it('still fetches a catalog when used without a parent resource', async () => {
  const load = vi.spyOn(api, 'getModelsMarketplace').mockResolvedValue(catalog);
  render(<I18nProvider><ModelPicker value="" onValueChange={() => {}} /></I18nProvider>);
  await waitFor(() => expect(load).toHaveBeenCalledOnce());
});

it('账号数使用完整单复数模板，切换语言时刷新副标题并保留模型名称', async () => {
  const models: MarketplaceModel[] = [0, 1, 2].map((count) => ({
    name: `自定义模型-${count}`, accountCount: count, tokenCount: 0,
    avgLatency: null, successRate: null, description: null, tags: [], supportedEndpointTypes: [], pricingSources: [],
    accounts: Array.from({ length: count }, (_, id) => ({ id, site: '站点', username: null, latency: null, unitCost: null, balance: null, tokens: [] })),
  }));
  function Harness() {
    const { toggleLanguage } = useI18n();
    return <><button onClick={toggleLanguage}>toggle</button><ModelPicker value="" onValueChange={() => {}} models={models} /></>;
  }
  render(<I18nProvider><Harness /></I18nProvider>);
  const input = screen.getByRole('combobox');
  const english = ['0 accounts', '1 account', '2 accounts'];
  const chinese = ['0 个账号', '1 个账号', '2 个账号'];
  for (const [step, expected] of [english, chinese, english].entries()) {
    if (step > 0) {
      fireEvent.keyDown(input, { key: 'Escape' });
      fireEvent.click(await screen.findByRole('button', { name: 'toggle' }));
    }
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    const options = await screen.findAllByRole('option');
    expect(options).toHaveLength(models.length);
    options.forEach((option, i) => {
      expect(within(option).getByText(models[i].name)).toBeTruthy();
      expect(within(option).getByText(expected[i])).toBeTruthy();
    });
  }
});
