// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { MarketplaceModel } from '../../../../server/shared/modelsMarketplace';
import type { RouteSummary } from '../../../../shared/routingManagement';
import { confirmWith, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { marketplace, marketplaceAccount, marketplaceModel } from './models/marketplaceModel.fixture';
import './models/ModelInspector';
import ModelsPage from './ModelsPage';

setupPageTests();

const summary = (id: number, value: Partial<RouteSummary> = {}): RouteSummary => ({
  id,
  modelPattern: `model-${id}`,
  displayName: null,
  displayIcon: null,
  routeMode: 'pattern',
  sourceRouteIds: [],
  modelMapping: null,
  routingStrategy: 'weighted',
  enabled: true,
  channelCount: 2,
  requestCount: 0,
  enabledChannelCount: 2,
  siteNames: [],
  decisionSnapshot: null,
  decisionRefreshedAt: null,
  ...value,
});

function serve(models: MarketplaceModel[], routes: RouteSummary[] = []) {
  server.on({ 'GET /api/models/marketplace': marketplace(models), 'GET /api/routes/summary': routes });
}

const names = () =>
  within(screen.getByRole('list', { name: '模型' }))
    .getAllByRole('button', { name: /^复制 / })
    .map((item) => item.getAttribute('aria-label')!.replace('复制 ', ''));
const shown = async (count: number) => waitFor(() => expect(names()).toHaveLength(count));

async function openFilter() {
  fireEvent.click(screen.getByRole('button', { name: '筛选' }));
  await screen.findByRole('group', { name: '排序' });
}
const pickFacet = (group: string, option: RegExp | string) =>
  fireEvent.click(within(screen.getByRole('group', { name: group })).getByRole('button', { name: option }));

const price = (input: number) => [{
  siteId: 1,
  siteName: '站点 1',
  accountId: 1,
  username: 'user-1',
  ownerBy: null,
  enableGroups: [],
  groupPricing: { default: { quotaType: 0, inputPerMillion: input, outputPerMillion: input * 4, cacheReadPerMillion: input / 10 } },
}];

describe('模型广场', () => {
  const [a, b, c] = [1, 2, 3].map((id) => marketplaceAccount({ id }));
  const models = [
    marketplaceModel('gpt-a', { accounts: [a!, b!, c!], avgLatency: 900, pricingSources: price(5), supportedEndpointTypes: ['openai'], routeIds: [1] }),
    marketplaceModel('claude-b', { accounts: [a!, b!], avgLatency: 300, pricingSources: price(3), supportedEndpointTypes: ['openai', 'anthropic'], routeIds: [1, 2] }),
    marketplaceModel('gemini-c', { accounts: [marketplaceAccount({ id: 4, available: false })] }),
    marketplaceModel('catalog-d', { accounts: [], pricingSources: price(1) }),
  ];

  it('可以按连接、路由、延迟、价格和名称排列，没有数值的排在最后', async () => {
    serve(models, [summary(1), summary(2)]);
    renderPage(<ModelsPage />);
    await shown(4);
    expect(names()[0]).toBe('gpt-a');
    await openFilter();
    pickFacet('排序', '路由最多');
    expect(names()[0]).toBe('claude-b');
    pickFacet('排序', '延迟最低');
    expect(names()).toEqual(['claude-b', 'gpt-a', 'catalog-d', 'gemini-c']);
    pickFacet('排序', '价格从低到高');
    expect(names()).toEqual(['catalog-d', 'claude-b', 'gpt-a', 'gemini-c']);
    pickFacet('排序', '价格从高到低');
    expect(names()).toEqual(['gpt-a', 'claude-b', 'catalog-d', 'gemini-c']);
    pickFacet('排序', '名称 Z–A');
    expect(names()).toEqual(['gpt-a', 'gemini-c', 'claude-b', 'catalog-d']);
  });

  it('写明有几个连接可用，不只靠灯的颜色', async () => {
    serve([marketplaceModel('gpt-a', { accounts: [a!, b!, marketplaceAccount({ id: 4, available: false })] })], []);
    renderPage(<ModelsPage />);
    await shown(1);
    expect(screen.getByText('2 / 3 个连接可用')).toBeTruthy();
  });

  it('分段列出没有可用连接和没有路由的模型', async () => {
    serve([...models, marketplaceModel('other-e', { routeIds: [1] }), marketplaceModel('other-f')], [summary(1), summary(2)]);
    renderPage(<ModelsPage />);
    await shown(6);
    const views = within(screen.getByRole('group', { name: '模型状态' }));
    fireEvent.click(views.getByRole('button', { name: /没有可用连接/ }));
    expect(names()).toEqual(['gemini-c', 'catalog-d']);
    fireEvent.click(views.getByRole('button', { name: /没有路由/ }));
    expect(names()).toEqual(['gemini-c', 'other-f', 'catalog-d']);
  });

  it.each([
    ['品牌', /Anthropic/, ['claude-b']],
    ['站点', /站点 3/, ['gpt-a']],
    ['状态', /有可用连接/, ['gpt-a', 'claude-b']],
    ['状态', /没有连接/, ['catalog-d']],
    ['接口', /Messages/, ['claude-b']],
  ])('按%s筛选 %s', async (group, option, expected) => {
    serve(models, [summary(1), summary(2)]);
    renderPage(<ModelsPage />);
    await shown(4);
    await openFilter();
    pickFacet(group, option);
    expect(names()).toEqual(expected);
    fireEvent.click(screen.getByRole('button', { name: `清除${group}筛选` }));
    expect(names()).toHaveLength(4);
  });

  it('点总览里的品牌只看这个品牌，再点一次恢复', async () => {
    const many = ['gpt-a', 'claude-b', 'gemini-c', 'deepseek-d', 'qwen-e', 'grok-f'].map((name) => marketplaceModel(name));
    serve(many);
    renderPage(<ModelsPage />);
    await shown(6);
    const brand = within(screen.getByRole('region', { name: '模型总览' })).getByRole('button', { name: /^Anthropic，/ });
    fireEvent.click(brand);
    expect(names()).toEqual(['claude-b']);
    fireEvent.click(brand);
    expect(names()).toHaveLength(6);
  });

  it('搜索没有结果时可以清除', async () => {
    serve(['a', 'b', 'c', 'd', 'e', 'f'].map((name) => marketplaceModel(`model-${name}`)));
    renderPage(<ModelsPage />);
    await shown(6);
    const search = screen.getByRole('searchbox');
    fireEvent.change(search, { target: { value: 'model-b' } });
    await waitFor(() => expect(names()).toEqual(['model-b']));
    fireEvent.change(search, { target: { value: 'nothing' } });
    fireEvent.click(await screen.findByRole('button', { name: '清除筛选' }));
    await shown(6);
  });

  it('重新读取所有连接的模型，完成后刷新列表', async () => {
    serve(models);
    renderPage(<ModelsPage />);
    await shown(4);
    server.on({
      'GET /api/models/marketplace': ({ query }: { query: URLSearchParams }) =>
        marketplace([...models, marketplaceModel('new-e')], query.get('refresh') === '1' ? 'job-1' : null),
      'GET /api/tasks/:id': { success: true, task: { id: 'job-1', status: 'succeeded', result: {} } },
    });
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '重新读取所有连接的模型' }));
    expect(await screen.findByText('模型已更新')).toBeTruthy();
    await shown(5);
    expect(server.requests('GET /api/tasks/:id')[0]!.params.id).toBe('job-1');
  });

  it('读取失败时说明原因', async () => {
    serve(models);
    server.on({ 'GET /api/models/marketplace': reply(500, { message: '目录暂时不可用' }) });
    renderPage(<ModelsPage />);
    expect((await screen.findByRole('alert')).textContent).toContain('目录暂时不可用');
  });

  it('还没有模型时先去添加连接', async () => {
    serve([]);
    renderPage(<ModelsPage />);
    expect((await screen.findByText('添加连接')).closest('a')?.getAttribute('href')).toBe('/sites?connect=any');
  });
});

describe('模型详情', () => {
  const open = async (path = '/models?inspect=gpt-a') => {
    const view = renderPage(<ModelsPage />, { path });
    return { ...view, panel: within(await screen.findByRole('dialog', { name: 'gpt-a' })) };
  };

  it('按客户端协议区分支持、未知和不支持的通道数', async () => {
    const empty = { supported: 0, unknown: 0, unsupported: 0 };
    serve([marketplaceModel('gpt-a', { protocolCounts: {
      chat: empty, messages: empty, gemini: empty, responses: { supported: 2, unknown: 3, unsupported: 4 },
    } })]);
    const { panel } = await open();
    expect(panel.getByText('同协议通道')).toBeTruthy();
    const table = within(panel.getByRole('table'));
    expect(table.getAllByRole('columnheader').map((header) => header.textContent)).toEqual(['协议', '支持', '未知', '不支持']);
    const row = within(table.getByRole('row', { name: /Responses/ }));
    expect(row.getAllByRole('cell').map((cell) => cell.textContent)).toEqual(['2', '3', '4']);
  });

  it('从列表打开后写进地址，关闭后恢复', async () => {
    serve([marketplaceModel('gpt-a')]);
    const { address } = renderPage(<ModelsPage />, { path: '/models' });
    fireEvent.click(await screen.findByRole('button', { name: 'gpt-a' }));
    const panel = within(await screen.findByRole('dialog', { name: 'gpt-a' }));
    expect(address()).toBe('/models?inspect=gpt-a');
    fireEvent.click(panel.getByRole('button', { name: '复制模型名' }));
    await waitFor(() => expect(copied()).toEqual(['gpt-a']));
    fireEvent.click(panel.getByRole('button', { name: '关闭' }));
    await waitFor(() => expect(address()).toBe('/models'));
  });

  it('列出接口、延迟、价格，以及每个连接的类型和余额', async () => {
    serve([
      marketplaceModel('gpt-a', {
        avgLatency: 1500,
        supportedEndpointTypes: ['openai', 'custom-type'],
        pricingSources: price(2),
        accounts: [marketplaceAccount({ latency: 420, balance: 12.5, credentialMode: 'apikey' })],
      }),
    ]);
    const { panel } = await open();
    expect(panel.getByText('Chat Completions、custom-type')).toBeTruthy();
    expect(panel.getByText('1.5 s')).toBeTruthy();
    expect(panel.getByText('API Key')).toBeTruthy();
    expect(panel.getByText('420 ms')).toBeTruthy();
    expect(panel.getByTitle('余额').textContent).toBe('$12.50');
    fireEvent.click(panel.getByRole('button', { name: '各连接的价格' }));
    expect(await panel.findByText('$2.00 / $8.00')).toBeTruthy();
    expect(panel.getByText(/缓存读/).textContent).toContain('$0.2');
  });

  it('停用和启用单个连接', async () => {
    serve([marketplaceModel('gpt-a', { accounts: [marketplaceAccount({ id: 5 })] })]);
    server.on({ 'POST /api/accounts/batch': { success: true, successIds: [5], failedItems: [] } });
    const { panel } = await open();
    fireEvent.click(panel.getByRole('switch', { name: '启用连接 user-5' }));
    expect(await screen.findByText('连接已停用')).toBeTruthy();
    expect(server.requests('POST /api/accounts/batch')[0]!.body).toEqual({ ids: [5], action: 'disable' });
  });

  it('全部停用前要确认；凭据失效的连接要先更新，不会被启用', async () => {
    serve([
      marketplaceModel('gpt-a', {
        accounts: [
          marketplaceAccount({ id: 1 }),
          marketplaceAccount({ id: 2 }),
          marketplaceAccount({ id: 3, status: 'disabled', available: false }),
          marketplaceAccount({ id: 4, status: 'expired', available: false }),
        ],
      }),
    ]);
    server.on({ 'POST /api/accounts/batch': { success: true, successIds: [], failedItems: [] } });
    const { panel } = await open();
    const menu = async (item: string) => {
      fireEvent.click(panel.getByRole('button', { name: '更多操作 连接' }));
      fireEvent.click(await screen.findByRole('menuitem', { name: item }));
    };
    expect(panel.getByText('更新凭据').closest('a')?.getAttribute('href')).toBe('/sites?connection=4');
    await menu('全部停用');
    expect(server.writes()).toEqual([]);
    await confirmWith('全部停用');
    expect(await screen.findByText('连接已停用')).toBeTruthy();
    await waitFor(() => expect(panel.getByRole('switch', { name: '启用连接 user-1' }).getAttribute('aria-disabled')).not.toBe('true'));
    await menu('全部启用');
    await waitFor(() => expect(server.requests('POST /api/accounts/batch')).toHaveLength(2));
    expect(server.requests('POST /api/accounts/batch').map((item) => item.body)).toEqual([
      { ids: [1, 2], action: 'disable' },
      { ids: [3], action: 'enable' },
    ]);
  });

  it('部分连接没有启用时列出原因', async () => {
    serve([marketplaceModel('gpt-a', { accounts: [marketplaceAccount({ id: 3, status: 'disabled', available: false })] })]);
    server.on({ 'POST /api/accounts/batch': { success: false, successIds: [], failedItems: [{ id: 3, message: '站点已停用' }] } });
    const { panel } = await open();
    expect(panel.getByRole('status').textContent).toContain('暂时不能调用');
    fireEvent.click(panel.getByRole('button', { name: '全部启用' }));
    expect(await screen.findByText(/站点已停用/)).toBeTruthy();
  });

  it.each([
    ['没有路由', [], '/routes?create=1&model=gpt-a'],
    ['只有匹配规则', [summary(1, { modelPattern: 'gpt-*' })], '/routes?create=1&model=gpt-a'],
  ])('%s时可以新建自己的路由', async (_, routes, href) => {
    serve([marketplaceModel('gpt-a', { routeIds: [1] })], routes);
    const { panel } = await open();
    expect(panel.getByText('新建路由').closest('a')?.getAttribute('href')).toBe(href);
  });

  it('已有自己的路由时直接去编辑', async () => {
    serve([marketplaceModel('gpt-a', { routeIds: [1] })], [summary(1, { modelPattern: 'gpt-a' })]);
    const { panel } = await open();
    expect(panel.getByRole('link', { name: 'gpt-a' }).getAttribute('href')).toBe('/routes?edit=1');
    expect(panel.getByText('2 条通道')).toBeTruthy();
    expect(panel.queryByText('新建路由')).toBeNull();
  });

  it('没有可用连接时不提供试用', async () => {
    serve([marketplaceModel('gpt-a'), marketplaceModel('gpt-b', { accounts: [marketplaceAccount({ available: false })] })]);
    const { panel } = await open();
    expect(panel.getByText('试用').closest('a')?.getAttribute('href')).toBe('/playground?model=gpt-a');
    renderPage(<ModelsPage />, { path: '/models?inspect=gpt-b' });
    const other = within(await screen.findByRole('dialog', { name: 'gpt-b' }));
    expect(other.queryByText('试用')).toBeNull();
  });
});
