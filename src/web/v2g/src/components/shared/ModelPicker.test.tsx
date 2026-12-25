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
  expect(screen.getByRole('combobox', { name: 'Select target model' })).toBeTruthy();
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

const catalogModel = (name: string): MarketplaceModel => ({
  name, accountCount: 0, tokenCount: 0, avgLatency: null, successRate: null, description: null,
  tags: [], supportedEndpointTypes: [], pricingSources: [], accounts: [],
});

it('写明路由别名和不在列表里的当前值，切换语言时一起切换，模型名不变', async () => {
  function Harness() {
    const { toggleLanguage } = useI18n();
    return <><button onClick={toggleLanguage}>toggle</button><ModelPicker value="已下线的模型" onValueChange={() => {}} models={[catalogModel('自定义模型')]} aliases={['别名']} /></>;
  }
  render(<I18nProvider><Harness /></I18nProvider>);
  const input = screen.getByRole('combobox');
  const notes = async () => {
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    const options = await screen.findAllByRole('option');
    const found = ['别名', '已下线的模型', '自定义模型'].map((name, index) => {
      expect(within(options[index]!).getByText(name)).toBeTruthy();
      return options[index]!.textContent!.replace(name, '');
    });
    fireEvent.keyDown(input, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('option')).toBeNull());
    return found;
  };
  const english = await notes();
  expect(english[2]).toBe('');
  fireEvent.click(screen.getByRole('button', { name: 'toggle' }));
  expect(await notes()).toEqual(['路由别名', '不在当前模型列表中', '']);
});

it('允许时可以直接使用输入的模型名，否则只能从列表里选', async () => {
  const change = vi.fn();
  const search = (allowCustom: boolean) => {
    render(<I18nProvider><ModelPicker value="" onValueChange={change} models={[catalogModel('model-a')]} allowCustom={allowCustom} /></I18nProvider>);
    const input = screen.getByRole('combobox');
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.change(input, { target: { value: 'model-new' } });
    return input;
  };
  search(false);
  await waitFor(() => expect(screen.queryByRole('option')).toBeNull());
  cleanup();
  const input = search(true);
  await screen.findByRole('option', { name: /model-new/ });
  await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
  fireEvent.keyDown(input, { key: 'Enter' });
  await waitFor(() => expect(change).toHaveBeenCalledWith('model-new'));
});
