// @vitest-environment jsdom
import { rpc, rebuilt } from '@/testing/routeRpc';
import { subscribedId, taskReply } from '../../../test-utils/taskEvents';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { MarketplaceAccount, MarketplaceModel } from '../../../../server/shared/modelsMarketplace';
import type { RouteSummary } from '../../../../shared/routingManagement';
import { confirmWith, copied, renderPage, reply, server, setupPageTests, type ServedRequest } from '@/testing/page';
import { account } from '@/testing/records';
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
  server.on({
    'GET /api/models/marketplace': marketplace(models),
    'GET /api/trpc/routes.summary': rpc(routes),
    'GET /api/accounts': { accounts: [] },
  });
}

/** 会记住启停的服务端，重新读取时返回改过的样子。refuse 为真时拒绝保存。 */
function remember(accounts: MarketplaceAccount[], modelsOf: (accounts: MarketplaceAccount[]) => MarketplaceModel[]) {
  const saved = { accounts, refuse: false };
  const turn = (ids: number[], status: string) => {
    saved.accounts = saved.accounts.map((item) => (ids.includes(item.id) ? { ...item, status } : item));
  };
  server.on({
    'GET /api/models/marketplace': () => marketplace(modelsOf(saved.accounts)),
    'GET /api/trpc/routes.summary': rpc([]),
    'GET /api/accounts': { accounts: [] },
    'PUT /api/accounts/:id': ({ params, body }: ServedRequest) => {
      if (saved.refuse) return reply(500, { message: '数据库正忙' });
      turn([Number(params.id)], (body as { status: string }).status);
      return { success: true };
    },
    'POST /api/accounts/batch': ({ body }: ServedRequest) => {
      const { ids, action } = body as { ids: number[]; action: string };
      turn(ids, action === 'enable' ? 'active' : 'disabled');
      return { success: true, successIds: ids, failedItems: [] };
    },
    'POST /api/trpc/routes.rebuild': rebuilt,
  });
  return saved;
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
      'GET /api/trpc/tasks.watch': taskReply('job-1', { result: {} }),
    });
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '重新读取所有连接的模型' }));
    expect(await screen.findByText('模型已更新')).toBeTruthy();
    await shown(5);
    expect(server.requests('GET /api/trpc/tasks.watch').map(subscribedId)).toEqual(['job-1']);
  });

  it('刷新回执缺少任务编号时只提供核实入口，不再提交或提示模型已更新', async () => {
    serve(models);
    renderPage(<ModelsPage />);
    await shown(4);
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '重新读取所有连接的模型' }));
    const verify = await screen.findByRole('button', { name: '刷新核实' });
    expect(screen.queryByText('模型已更新')).toBeNull();
    const reads = () => server.requests('GET /api/models/marketplace');
    const before = reads().length;
    fireEvent.click(verify);
    await waitFor(() => expect(reads().length).toBeGreaterThan(before));
    expect(reads().filter(request => request.query.get('refresh') === '1')).toHaveLength(1);
    expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(0);
  });

  it('重新读取时有的连接没有读到模型，写明是哪个、为什么', async () => {
    serve(models);
    renderPage(<ModelsPage />);
    await shown(4);
    server.on({
      'GET /api/models/marketplace': marketplace(models, 'job-1'),
      'GET /api/trpc/tasks.watch': taskReply('job-1', {
        result: {
          refresh: [
            { accountId: 1, status: 'success', modelCount: 4 },
            { accountId: 2, status: 'failed', errorMessage: '站点返回 403' },
            { accountId: 3, status: 'skipped', errorMessage: '连接已停用' },
          ],
        },
      }),
      'GET /api/accounts': { accounts: [account({ id: 2, displayName: '备用' })] },
    });
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '重新读取所有连接的模型' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('1 个连接没有读到模型');
    expect(alert.textContent).toContain('备用');
    expect(alert.textContent).toContain('站点返回 403');
    expect(screen.queryByText('模型已更新')).toBeNull();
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
    fireEvent.click(screen.getByRole('button', { name: '同协议通道' }));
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
    fireEvent.click(panel.getByRole('button', { name: /^关闭/ }));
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

  const only = (accounts: MarketplaceAccount[]) => [marketplaceModel('gpt-a', { accounts })];
  const power = (panel: ReturnType<typeof within>, name: string) =>
    panel.getByRole('switch', { name: `启用连接 ${name}` });
  const isOn = (panel: ReturnType<typeof within>, name: string) =>
    power(panel, name).getAttribute('aria-checked') === 'true';
  const reread = (times = 2) =>
    waitFor(() => expect(server.requests('GET /api/models/marketplace').length).toBeGreaterThanOrEqual(times));

  it('一拨开关就停用，保存后还是停用的', async () => {
    remember([marketplaceAccount({ id: 5 }), marketplaceAccount({ id: 6 })], only);
    const { panel } = await open();
    fireEvent.click(power(panel, 'user-5'));
    expect(isOn(panel, 'user-5')).toBe(false);
    await waitFor(() => expect(server.requests('PUT /api/accounts/:id')[0]?.body).toEqual({ status: 'disabled' }));
    await reread();
    expect(isOn(panel, 'user-5')).toBe(false);
    expect(isOn(panel, 'user-6')).toBe(true);
  });

  it('没有停用时弹回来，原因写在这一行，可以重试', async () => {
    const saved = remember([marketplaceAccount({ id: 5 }), marketplaceAccount({ id: 6 })], only);
    saved.refuse = true;
    const { panel } = await open();
    fireEvent.click(power(panel, 'user-5'));
    const alert = await panel.findByRole('alert');
    expect(alert.textContent).toContain('没有停用：数据库正忙');
    expect(isOn(panel, 'user-5')).toBe(true);
    saved.refuse = false;
    fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
    await reread(3);
    expect(isOn(panel, 'user-5')).toBe(false);
    expect(panel.queryByRole('alert')).toBeNull();
  });

  it('关掉详情以后才知道没有停用，用提示说明是哪个', async () => {
    const saved = remember([marketplaceAccount({ id: 5 })], only);
    let refuse = () => {};
    server.on({
      'PUT /api/accounts/:id': () =>
        new Promise((resolve) => {
          refuse = () => resolve(reply(500, { message: '数据库正忙' }));
        }),
    });
    const { panel, address } = await open();
    fireEvent.click(power(panel, 'user-5'));
    fireEvent.click(panel.getByRole('button', { name: /^关闭/ }));
    await waitFor(() => expect(address()).toBe('/models'));
    refuse();
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('没有停用');
    expect(alert.textContent).toContain('user-5');
    expect(alert.textContent).toContain('数据库正忙');
    expect(saved.accounts[0]!.status).toBe('active');
  });

  it('拨过开关的连接留在原来的位置', async () => {
    remember([1, 2, 3].map((id) => marketplaceAccount({ id })), only);
    const { panel } = await open();
    const order = () => panel.getAllByRole('switch').map((item) => item.getAttribute('aria-label'));
    const before = order();
    fireEvent.click(power(panel, 'user-1'));
    await reread();
    expect(order()).toEqual(before);
    expect(isOn(panel, 'user-1')).toBe(false);
  });

  it('全部停用前要确认；凭据失效的连接要先更新，不会被启用', async () => {
    remember(
      [
        marketplaceAccount({ id: 1 }),
        marketplaceAccount({ id: 2 }),
        marketplaceAccount({ id: 3, status: 'disabled' }),
        marketplaceAccount({ id: 4, status: 'expired', available: false }),
      ],
      only,
    );
    const { panel } = await open();
    const menu = async (item: string) => {
      fireEvent.click(panel.getByRole('button', { name: '更多操作 连接' }));
      fireEvent.click(await screen.findByRole('menuitem', { name: item }));
    };
    expect(panel.getByText('更新凭据').closest('a')?.getAttribute('href')).toBe('/sites?connection=4');
    await menu('全部停用');
    expect(server.writes()).toEqual([]);
    await confirmWith('全部停用');
    expect(await screen.findByText('已停用 2 个连接')).toBeTruthy();
    expect(isOn(panel, 'user-1')).toBe(false);
    await menu('全部启用');
    expect(await screen.findByText('已启用 3 个连接')).toBeTruthy();
    expect(server.requests('POST /api/accounts/batch').map((item) => item.body)).toEqual([
      { ids: [1, 2], action: 'disable' },
      { ids: [1, 2, 3], action: 'enable' },
    ]);
    // 批量启用时服务器不会更新路由，要再补一次。
    await waitFor(() => expect(server.requests('POST /api/trpc/routes.rebuild')).toHaveLength(1));
  });

  it('有的连接没有启用时，写明是哪个、为什么', async () => {
    remember([marketplaceAccount({ id: 3, status: 'disabled' }), marketplaceAccount({ id: 4, status: 'disabled' })], only);
    server.on({
      'POST /api/accounts/batch': { success: true, successIds: [4], failedItems: [{ id: 3, message: '站点已停用' }] },
    });
    const { panel } = await open();
    fireEvent.click(panel.getByRole('button', { name: '全部启用' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('1 个连接没有启用');
    expect(alert.textContent).toContain('user-3');
    expect(alert.textContent).toContain('站点已停用');
    expect(isOn(panel, 'user-3')).toBe(false);
  });

  it('恢复连接后，原处说明可以调用了，试用随即可用', async () => {
    remember([marketplaceAccount({ id: 3, status: 'disabled' })], only);
    const { panel } = await open();
    expect(panel.getByRole('status').textContent).toContain('暂时不能调用');
    expect(panel.getByRole('button', { name: '试用' })).toHaveProperty('disabled', true);
    fireEvent.click(power(panel, 'user-3'));
    expect(panel.getByRole('status').textContent).toBe('可以调用了');
    expect(panel.getByRole('link', { name: '试用' }).getAttribute('href')).toBe('/playground?model=gpt-a');
    await reread();
    expect(panel.getByRole('status').textContent).toBe('可以调用了');
  });

  it('自己停用最后一个连接时，不在上面插入说明', async () => {
    remember([marketplaceAccount({ id: 3 })], only);
    const { panel } = await open();
    fireEvent.click(power(panel, 'user-3'));
    expect(panel.getByRole('button', { name: '试用' })).toHaveProperty('disabled', true);
    expect(panel.queryByRole('status')).toBeNull();
    await reread();
  });

  it('连接启用了但站点停用时，写明是站点的原因', async () => {
    remember([marketplaceAccount({ id: 3, siteStatus: 'disabled' })], only);
    const { panel } = await open();
    expect(panel.getByText('站点已停用')).toBeTruthy();
  });

  it('在筛选里启用连接，模型先留在原处，数量马上更新', async () => {
    const plain = ['b', 'c', 'd', 'e', 'f'].map((name) => marketplaceModel(`model-${name}`, { accounts: [marketplaceAccount({ id: 9 })] }));
    remember([marketplaceAccount({ id: 3, status: 'disabled' })], (accounts) => [...only(accounts), ...plain]);
    const { panel, address } = await open('/models?view=unavailable&inspect=gpt-a');
    const count = () => screen.getByText('没有可用连接').closest('button')!.textContent;
    expect(count()).toContain('1');
    fireEvent.click(power(panel, 'user-3'));
    expect(count()).toContain('0');
    await reread();
    fireEvent.click(panel.getByRole('button', { name: /^关闭/ }));
    await waitFor(() => expect(address()).toBe('/models?view=unavailable'));
    expect(names()).toEqual(['gpt-a']);
    fireEvent.click(screen.getByRole('button', { name: /^全部/ }));
    await shown(6);
    // 重新归类以后，这一段没有模型了。
    expect(screen.queryByRole('button', { name: /没有可用连接/ })).toBeNull();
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

  it('没有可用连接时不能试用', async () => {
    serve([marketplaceModel('gpt-a'), marketplaceModel('gpt-b', { accounts: [marketplaceAccount({ available: false })] })]);
    const { panel } = await open();
    expect(panel.getByText('试用').closest('a')?.getAttribute('href')).toBe('/playground?model=gpt-a');
    renderPage(<ModelsPage />, { path: '/models?inspect=gpt-b' });
    const other = within(await screen.findByRole('dialog', { name: 'gpt-b' }));
    expect(other.getByRole('button', { name: '试用' })).toHaveProperty('disabled', true);
  });
});
