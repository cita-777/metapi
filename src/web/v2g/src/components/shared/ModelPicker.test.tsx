// @vitest-environment jsdom
import { StrictMode } from 'react';
import { act, create } from 'react-test-renderer';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, type MarketplaceModel, type ModelsMarketplaceResponse } from '../../../../api';
import { I18nProvider, useI18n } from '../../i18n';
import { Combobox, type ComboOption } from '@/components/ui/combobox';
import { persistAuthSession } from '../../../../authSession';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { ModelPicker } from './ModelPicker';

vi.mock('@/components/ui/combobox', () => ({ Combobox: () => null }));
vi.mock('./BrandAvatar', () => ({ BrandAvatar: () => null }));
const catalog: ModelsMarketplaceResponse = { models: [], meta: { refreshRequested: false, refreshQueued: false, refreshReused: false, refreshRunning: false, refreshJobId: null, includePricing: false } };
let root: ReturnType<typeof create> | undefined;
beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => values.set(key, value), removeItem: (key: string) => values.delete(key) });
  persistAuthSession(undefined, 'test');
});
afterEach(async () => { await act(async () => root?.unmount()); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
function ParentCatalog() {
  const resource = useDomainResource(['models'], (signal) => api.getModelsMarketplace({ scope: 'known' }, { signal }));
  return <ModelPicker value="" onValueChange={() => {}} models={resource.data?.models ?? null} />;
}
it('reuses the parent catalog during initial loading, resolution and invalidation', async () => {
  let resolve!: (value: ModelsMarketplaceResponse) => void;
  const load = vi.spyOn(api, 'getModelsMarketplace').mockImplementation(() => new Promise((accept) => { resolve = accept; }));
  await act(async () => { root = create(<StrictMode><I18nProvider><ParentCatalog /></I18nProvider></StrictMode>); });
  expect(load).toHaveBeenCalledTimes(1);
  await act(async () => resolve(catalog));
  expect(load).toHaveBeenCalledTimes(1);
  await act(async () => invalidateDomains(['models']));
  expect(load).toHaveBeenCalledTimes(2);
});
it('still fetches a catalog when used without a parent resource', async () => {
  const load = vi.spyOn(api, 'getModelsMarketplace').mockResolvedValue(catalog);
  await act(async () => { root = create(<I18nProvider><ModelPicker value="" onValueChange={() => {}} /></I18nProvider>); });
  expect(load).toHaveBeenCalledOnce();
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
  await act(async () => { root = create(<I18nProvider><Harness /></I18nProvider>); });
  for (const expected of [['0 accounts', '1 account', '2 accounts'], ['0 个账号', '1 个账号', '2 个账号'], ['0 accounts', '1 account', '2 accounts']]) {
    const options: ComboOption[] = root!.root.findByType(Combobox).props.options;
    expect(options.map((option) => option.description)).toEqual(expected);
    expect(options.map((option) => option.label)).toEqual(models.map((model) => model.name));
    await act(async () => root!.root.findByType('button').props.onClick());
  }
});
