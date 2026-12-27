// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ManagedRoute, ManagedRouteChannel } from '../../../../shared/routingManagement';
import type { MarketplaceModel } from '../../../../server/shared/modelsMarketplace';
import { chooseFromMenu, chooseOption, confirmWith, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { channel, route, site } from '@/testing/records';
import { marketplace, marketplaceAccount, marketplaceModel } from './models/marketplaceModel.fixture';
import './routes/RouteInspector';
import RoutesPage from './RoutesPage';

setupPageTests();

type Candidate = { eligible?: boolean; probability?: number; reason?: string; recentlyFailed?: boolean };

const decisionOf = (item: ManagedRoute, candidates: Record<number, Candidate> = {}) => ({
  requestedModel: item.modelPattern,
  actualModel: item.modelPattern,
  matched: true,
  summary: ['命中路由'],
  candidates: item.channels.map((entry) => ({
    channelId: entry.id,
    accountId: entry.accountId,
    username: entry.account.username ?? '',
    siteName: entry.site.name,
    tokenName: '',
    priority: entry.priority ?? 0,
    weight: entry.weight ?? 10,
    eligible: true,
    recentlyFailed: false,
    avoidedByRecentFailure: false,
    probability: 100 / item.channels.length,
    reason: '',
    ...candidates[entry.id],
  })),
});

/** 准备页面打开时读取的接口。candidates 按通道编号写服务端的判断。 */
function serve(
  routes: ManagedRoute[],
  { models = [], candidates = {} }: { models?: MarketplaceModel[]; candidates?: Record<number, Candidate> } = {},
) {
  server.on({
    'GET /api/routes': routes,
    'GET /api/routes/defaults': { preset: 'balanced' },
    'GET /api/models/marketplace': marketplace(models),
    'GET /api/models/token-candidates': { models: {}, modelsWithoutToken: {}, modelsMissingTokenGroups: {}, endpointTypesByModel: {} },
    'POST /api/routes/decision/route-wide/batch': {
      success: true,
      decisions: Object.fromEntries(routes.map((item) => [item.id, decisionOf(item, candidates)])),
    },
    'GET /api/routes/:id/channels': ({ params }: { params: { id: string } }) =>
      routes.find((item) => item.id === Number(params.id))?.channels ?? [],
  });
}

const channels = (routeId: number, ...values: Partial<ManagedRouteChannel>[]) =>
  values.map((value) => channel({ routeId, ...value }));

/** 修改类的请求。页面自己读取选路概率也用 POST，不算在内。 */
const changes = () => server.writes().filter((item) => !item.includes('/decision/route-wide/'));

const rowNames = () =>
  screen
    .getAllByRole('switch', { name: /^启用路由 / })
    .map((item) => item.getAttribute('aria-label')!.replace('启用路由 ', ''));
const list = async (count: number) => waitFor(() => expect(rowNames()).toHaveLength(count));

async function openFilter() {
  fireEvent.click(screen.getByRole('button', { name: '筛选' }));
  await screen.findByRole('group', { name: '排序' });
}
const pickFacet = (group: string, option: RegExp | string) =>
  fireEvent.click(within(screen.getByRole('group', { name: group })).getByRole('button', { name: option }));

async function openEditor(path: string) {
  const view = renderPage(<RoutesPage />, { path });
  const editor = within(await screen.findByRole('dialog', { name: '编辑路由' }));
  return { ...view, editor };
}
/** 点开一条通道的详情。 */
const openChannel = (name: string) =>
  fireEvent.click(screen.getByRole('button', { name: new RegExp(`^${name}(?! 优先级)`), expanded: false }));
const save = () => fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
/** 每一档里的连接名。 */
const shownTiers = () =>
  screen.getAllByRole('list').flatMap((tier) => {
    const items = within(tier).queryAllByRole('listitem', { name: /按上下方向键调整顺序/ });
    return items.length ? [items.map((item) => item.getAttribute('aria-label')!.split('，')[0])] : [];
  });

describe('路由列表', () => {
  const routes = [
    route({ id: 1, modelPattern: 'gpt-a', channels: channels(1, { id: 1, successCount: 2 }, { id: 2 }) }),
    route({ id: 2, modelPattern: 'claude-b', routingStrategy: 'round_robin', channels: channels(2, { id: 3, successCount: 90, failCount: 10 }) }),
    route({ id: 3, modelPattern: 're:^gemini-', displayName: 'gemini-all', enabled: false, channels: channels(3, { id: 4 }) }),
    route({ id: 4, modelPattern: 'fast', displayName: 'fast', routeMode: 'explicit_group', sourceRouteIds: [1], channels: channels(1, { id: 1, successCount: 2 }) }),
    route({ id: 5, modelPattern: 'empty', channels: [] }),
  ];

  it('默认按使用次数排列，可以换成别的顺序', async () => {
    serve(routes);
    renderPage(<RoutesPage />);
    await list(5);
    expect(rowNames()).toEqual(['claude-b', 'fast', 'gpt-a', 'empty', 'gemini-all']);
    await openFilter();
    pickFacet('排序', '通道最多');
    expect(rowNames()[0]).toBe('gpt-a');
    pickFacet('排序', '可用通道最少');
    expect(rowNames()[0]).toBe('empty');
    pickFacet('排序', '名称 Z–A');
    expect(rowNames()).toEqual(['gpt-a', 'gemini-all', 'fast', 'empty', 'claude-b']);
  });

  it('分段列出要处理的路由', async () => {
    serve([...routes, route({ id: 6, modelPattern: 'other', channels: channels(6, { id: 9 }) })]);
    renderPage(<RoutesPage />);
    await list(6);
    const views = within(screen.getByRole('group', { name: '路由状态' }));
    fireEvent.click(views.getByRole('button', { name: /没有可用通道/ }));
    expect(rowNames()).toEqual(['empty']);
    expect(screen.getByText('还没有通道')).toBeTruthy();
    fireEvent.click(views.getByRole('button', { name: /已停用/ }));
    expect(rowNames()).toEqual(['gemini-all']);
  });

  it.each([
    ['品牌', /Anthropic/, ['claude-b']],
    ['站点', /站点 3/, ['claude-b']],
    ['调度方式', /轮询/, ['claude-b']],
    ['类型', /匹配规则/, ['gemini-all']],
    ['类型', /合并路由/, ['fast']],
    ['状态', /多条通道/, ['gpt-a']],
    ['状态', /没有通道/, ['empty']],
  ])('按%s筛选 %s', async (group, option, names) => {
    serve(routes);
    renderPage(<RoutesPage />);
    await list(5);
    await openFilter();
    pickFacet(group, option);
    expect(rowNames()).toEqual(names);
    fireEvent.click(screen.getByRole('button', { name: `清除${group}筛选` }));
    expect(rowNames()).toHaveLength(5);
  });

  it('知道模型支持哪些接口时，可以按接口筛选', async () => {
    serve(routes, {
      models: [marketplaceModel('claude-b', { supportedEndpointTypes: ['anthropic'], routeIds: [2] }),
        marketplaceModel('gpt-a', { supportedEndpointTypes: ['openai'], routeIds: [1] })],
    });
    renderPage(<RoutesPage />);
    await list(5);
    await openFilter();
    await screen.findByRole('group', { name: '接口' });
    pickFacet('接口', /Messages/);
    expect(rowNames()).toEqual(['claude-b']);
  });

  it('?model= 只显示能调用这个模型的路由，清除后显示全部', async () => {
    serve(routes, { models: [marketplaceModel('gpt-a', { routeIds: [1, 4] })] });
    const { address } = renderPage(<RoutesPage />, { path: '/routes?model=gpt-a' });
    await list(2);
    expect(rowNames()).toEqual(['fast', 'gpt-a']);
    fireEvent.click(screen.getByRole('button', { name: '清除模型筛选' }));
    await list(5);
    expect(address()).toBe('/routes');
  });

  it('搜索时也查找站点和连接名称', async () => {
    serve([...routes, route({ id: 6, modelPattern: 'other', channels: channels(6, { id: 9 }) })]);
    renderPage(<RoutesPage />);
    await list(6);
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'user-9' } });
    await waitFor(() => expect(rowNames()).toEqual(['other']));
  });

  it('读取失败时说明原因，可以重试', async () => {
    serve(routes);
    server.on({ 'GET /api/routes': reply(500, { message: '数据库暂时不可用' }) });
    renderPage(<RoutesPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('数据库暂时不可用');
    server.on({ 'GET /api/routes': routes });
    fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
    await list(5);
  });
});

describe('路由操作', () => {
  const one = route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }) });

  it('列表里的开关立即生效', async () => {
    serve([one]);
    server.on({ 'PUT /api/routes/:id': {} });
    renderPage(<RoutesPage />);
    fireEvent.click(await screen.findByRole('switch', { name: '启用路由 model-a' }));
    await waitFor(() => expect(server.requests('PUT /api/routes/:id')[0]?.body).toEqual({ enabled: false }));
  });

  it('手机上没有开关，在菜单里停用', async () => {
    serve([one]);
    server.on({ 'PUT /api/routes/:id': {} });
    renderPage(<RoutesPage />, { width: 390 });
    await screen.findByRole('button', { name: '更多操作 model-a' });
    await chooseFromMenu('model-a', '停用');
    await waitFor(() => expect(server.requests('PUT /api/routes/:id')[0]?.body).toEqual({ enabled: false }));
  });

  it('复制路由', async () => {
    serve([one]);
    server.on({ 'POST /api/routes/:id/copy': { success: true, id: 8 } });
    renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '复制');
    expect(await screen.findByText('路由已复制')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/routes/7/copy']);
  });

  it('删除前要确认；服务器拒绝时说明原因', async () => {
    serve([one]);
    server.on({ 'DELETE /api/routes/:id': reply(409, { message: '路由正在使用' }) });
    renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '删除');
    expect(changes()).toEqual([]);
    await confirmWith('删除路由');
    expect(await screen.findByText(/路由正在使用/)).toBeTruthy();
    expect(rowNames()).toEqual(['model-a']);
  });

  it('导出包含路由内容的文件', async () => {
    serve([one]);
    const saved: Blob[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    vi.stubGlobal('URL', Object.assign(class extends URL {}, {
      createObjectURL: (blob: Blob) => { saved.push(blob); return 'blob:test'; },
      revokeObjectURL: () => {},
    }));
    renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '导出');
    expect(await screen.findByText('路由已导出')).toBeTruthy();
    expect(saved).toHaveLength(1);
  });

  it('最近失败过的路由可以清除冷却，正常的路由没有这一项', async () => {
    serve([one, route({ id: 8, modelPattern: 'model-b', channels: channels(8, { id: 2 }) })], {
      candidates: { 1: { recentlyFailed: true } },
    });
    server.on({ 'POST /api/routes/:id/cooldown/clear': { success: true } });
    renderPage(<RoutesPage />);
    await list(2);
    fireEvent.click(screen.getByRole('button', { name: '更多操作 model-b' }));
    await screen.findByRole('menuitem', { name: '编辑' });
    expect(screen.queryByRole('menuitem', { name: '清除冷却' })).toBeNull();
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    await chooseFromMenu('model-a', '清除冷却');
    expect(await screen.findByText('冷却已清除')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/routes/7/cooldown/clear']);
  });

  it('查看模型跳到模型详情', async () => {
    serve([one], { models: [marketplaceModel('model-a', { routeIds: [7] })] });
    const { address } = renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '查看模型');
    expect(address()).toBe('/models?inspect=model-a');
  });

  it('批量修改调度方式和删除所选的路由', async () => {
    serve([one, route({ id: 8, modelPattern: 'model-b' }), route({ id: 9, modelPattern: 'model-c' })]);
    server.on({ 'PUT /api/routes/:id': {}, 'DELETE /api/routes/:id': {} });
    renderPage(<RoutesPage />);
    await list(3);
    fireEvent.click(screen.getByRole('button', { name: '批量选择' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 model-a' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 model-b' }));
    fireEvent.click(screen.getByRole('button', { name: '调度方式' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '稳定优先' }));
    await waitFor(() => expect(changes()).toEqual(['PUT /api/routes/7', 'PUT /api/routes/8']));
    expect(server.requests('PUT /api/routes/:id')[0]!.body).toEqual({ routingStrategy: 'stable_first' });
    const remove = screen.getByRole('button', { name: '删除' });
    await waitFor(() => expect(remove).toHaveProperty('disabled', false));
    fireEvent.click(remove);
    fireEvent.click(await screen.findByRole('button', { name: '删除路由' }));
    await waitFor(() => expect(changes().slice(2)).toEqual(['DELETE /api/routes/7', 'DELETE /api/routes/8']));
  });

  it('缺少令牌的连接列在菜单里，可以直接去添加', async () => {
    serve([one]);
    server.on({
      'GET /api/models/token-candidates': {
        models: {},
        endpointTypesByModel: {},
        modelsWithoutToken: { 'model-b': [{ accountId: 3, username: 'user-3', siteId: 1, siteName: '站点 1' }] },
        modelsMissingTokenGroups: {},
      },
    });
    renderPage(<RoutesPage />);
    await list(1);
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: /缺少令牌的连接/ }));
    const panel = within(await screen.findByRole('dialog', { name: '缺少令牌的连接' }));
    expect(panel.getByText('user-3')).toBeTruthy();
    expect(panel.getByText('model-b')).toBeTruthy();
    expect(panel.getByText('添加令牌').closest('a')?.getAttribute('href')).toBe('/tokens?accountId=3&create=1');
  });

  it('按站点禁用模型：保存后重新生成路由，立即生效', async () => {
    serve([one]);
    server.on({
      'GET /api/sites': [site()],
      'GET /api/sites/:id/disabled-models': { siteId: 1, models: ['model-old'] },
      'GET /api/sites/:id/available-models': { siteId: 1, models: ['model-a', 'model-old'] },
      'PUT /api/sites/:id/disabled-models': { siteId: 1, models: [] },
      'POST /api/routes/rebuild': { success: true },
    });
    renderPage(<RoutesPage />);
    await list(1);
    fireEvent.click(screen.getByRole('button', { name: '更多操作' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: '按站点禁用模型' }));
    await screen.findByRole('dialog', { name: '按站点禁用模型' });
    await waitFor(() => expect(server.requests('GET /api/sites')).not.toHaveLength(0));
    await chooseOption('选择站点', '站点 1');
    fireEvent.click(await screen.findByRole('button', { name: '移除 model-old' }));
    save();
    expect(await screen.findByText('禁用的模型已保存')).toBeTruthy();
    expect(server.requests('PUT /api/sites/:id/disabled-models')[0]!.body).toEqual({ models: [] });
    expect(changes()).toEqual(['PUT /api/sites/1/disabled-models', 'POST /api/routes/rebuild']);
  });
});

describe('没有路由时', () => {
  it('有连接时可以按现有连接生成', async () => {
    serve([], { models: [marketplaceModel('model-a')] });
    server.on({ 'POST /api/routes/rebuild': { success: true } });
    renderPage(<RoutesPage />);
    fireEvent.click(await screen.findByRole('button', { name: '按现有连接生成' }));
    expect(await screen.findByText('路由已重新生成')).toBeTruthy();
    expect(server.requests('POST /api/routes/rebuild')[0]!.body).toEqual({ refreshModels: true });
  });

  it('还没有连接时先去添加', async () => {
    serve([]);
    renderPage(<RoutesPage />);
    expect((await screen.findByText('添加连接')).closest('a')?.getAttribute('href')).toBe('/sites?connect=any');
  });

  it.each([
    ['/routes', 'disabled'],
    ['/routes?model=model-a', 'disabled'],
    ['/routes?model=model-a', 'expired'],
  ])('%s 下所有连接为 %s 时提示没有可用的连接，不显示按现有连接生成或无匹配', async (path, status) => {
    serve([], {
      models: [marketplaceModel('model-a', { accounts: [marketplaceAccount({ id: 1, status })] })],
    });
    renderPage(<RoutesPage />, { path });
    expect(await screen.findByText('没有可用的连接')).toBeTruthy();
    expect(screen.getByText('查看连接').closest('a')?.getAttribute('href')).toBe('/sites');
    expect(screen.queryByRole('button', { name: '按现有连接生成' })).toBeNull();
    expect(screen.queryByText('没有匹配的记录')).toBeNull();
  });
});

describe('新建路由', () => {
  const created = { ...route({ id: 20 }), channels: [] };
  const createEditor = async (path = '/routes?create=1') => {
    renderPage(<RoutesPage />, { path });
    return within(await screen.findByRole('dialog', { name: '新建路由' }));
  };
  const create = () => fireEvent.click(screen.getByRole('button', { name: '创建路由' }));
  const mode = (editor: ReturnType<typeof within>, name: string) =>
    fireEvent.click(editor.getByRole('tab', { name }));

  it('从模型广场带入模型，不选通道时由服务端自动加入', async () => {
    serve([]);
    server.on({ 'POST /api/routes': created });
    await createEditor('/routes?create=1&model=model-a');
    create();
    expect(await screen.findByText('路由已创建')).toBeTruthy();
    expect(server.requests('POST /api/routes')[0]!.body).toMatchObject({ modelPattern: 'model-a', routeMode: 'pattern' });
    expect(changes()).toEqual(['POST /api/routes']);
  });

  it('没有选模型时不提交，并说明缺什么', async () => {
    serve([]);
    await createEditor();
    create();
    const message = await screen.findByRole('alert');
    expect(message.textContent).toBe('请选择模型，或填写匹配规则');
    expect(changes()).toEqual([]);
    // 焦点移到要填的那一项，错误也和它关联。
    const model = screen.getByRole('combobox', { name: '选择目标模型' });
    expect(document.activeElement).toBe(model);
    expect(model.getAttribute('aria-invalid')).toBe('true');
    expect(model.getAttribute('aria-describedby')).toBe(message.id);
  });

  it('匹配规则写错时说明原因，不提交；改对后可以创建', async () => {
    serve([]);
    server.on({
      'GET /api/routes/match-models': ({ query }: { query: URLSearchParams }) =>
        query.get('pattern') === 're:^(' ? { matches: [], error: '无效的正则' } : { matches: ['model-a'] },
      'POST /api/routes': created,
    });
    const editor = await createEditor();
    mode(editor, '正则');
    create();
    expect((await editor.findByRole('alert')).textContent).toBe('请选择模型，或填写匹配规则');
    const pattern = editor.getByRole('textbox', { name: '正则表达式' });
    expect(document.activeElement).toBe(pattern);
    fireEvent.change(pattern, { target: { value: '^(' } });
    await editor.findByText('无效的正则');
    const message = editor.getByRole('alert');
    expect(message.textContent).toBe('无效的正则');
    expect(pattern.getAttribute('aria-invalid')).toBe('true');
    expect(pattern.getAttribute('aria-describedby')).toBe(message.id);
    create();
    expect(changes()).toEqual([]);
    fireEvent.change(pattern, { target: { value: '^model-' } });
    await editor.findByText(/匹配到 1 个模型/);
    expect(pattern.getAttribute('aria-invalid')).toBeNull();
    create();
    await waitFor(() => expect(changes()).toEqual(['POST /api/routes']));
  });

  it('合并路由缺少名称或来源时，焦点移到缺的那一项', async () => {
    serve([route({ id: 1, modelPattern: 'model-a' })]);
    const editor = await createEditor();
    mode(editor, '合并路由');
    create();
    const name = editor.getByRole('textbox', { name: '对外模型名' });
    expect((await editor.findByRole('alert')).textContent).toBe('请填写对外模型名');
    expect(document.activeElement).toBe(name);
    fireEvent.change(name, { target: { value: 'fast' } });
    expect(editor.queryByRole('alert')).toBeNull();
    create();
    expect((await editor.findByRole('alert')).textContent).toBe('请至少勾选一条要合并的路由');
    expect(document.activeElement).toBe(editor.getByRole('checkbox', { name: /model-a/ }));
    expect(changes()).toEqual([]);
  });

  it.each([
    ['通配符', 'model-*', 'model-*'],
    ['正则', '^model-', 're:^model-'],
  ])('%s：显示匹配到几个模型', async (name, text, pattern) => {
    serve([]);
    server.on({
      'GET /api/routes/match-models': ({ query }: { query: URLSearchParams }) => ({
        matches: query.get('pattern') === pattern ? ['model-a', 'model-b'] : [],
      }),
      'POST /api/routes': created,
    });
    const editor = await createEditor();
    mode(editor, name);
    fireEvent.change(await editor.findByRole('textbox', { name: name === '正则' ? '正则表达式' : '通配符' }), { target: { value: text } });
    expect(await editor.findByText(/匹配到 2 个模型/)).toBeTruthy();
    create();
    await waitFor(() => expect(server.requests('POST /api/routes')[0]?.body).toMatchObject({ modelPattern: pattern }));
  });

  it('合并路由：勾选来源，用自己的名称对外', async () => {
    serve([route({ id: 1, modelPattern: 'model-a' }), route({ id: 2, modelPattern: 'model-b' }), route({ id: 3, modelPattern: 'model-*' })]);
    server.on({ 'POST /api/routes': created });
    const editor = await createEditor();
    mode(editor, '合并路由');
    const names = editor.getAllByRole('checkbox');
    // 匹配规则不能作为来源。
    expect(names).toHaveLength(2);
    fireEvent.click(editor.getByRole('checkbox', { name: /model-b/ }));
    fireEvent.change(editor.getByRole('textbox', { name: '对外模型名' }), { target: { value: 'fast' } });
    create();
    await waitFor(() =>
      expect(server.requests('POST /api/routes')[0]?.body).toMatchObject({ routeMode: 'explicit_group', displayName: 'fast', sourceRouteIds: [2] }),
    );
  });
});

describe('编辑路由', () => {
  const three = (value: Partial<ManagedRoute> = {}) =>
    route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2 }, { id: 3, priority: 1 }), ...value });

  it('按优先级分档显示，方向键和菜单都能换档', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {}, 'PUT /api/channels/batch': { success: true } });
    await openEditor('/routes?edit=7');
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    const item = (name: string) => screen.getByRole('listitem', { name: new RegExp(`^${name}，`) });
    fireEvent.keyDown(item('user-3'), { key: 'ArrowUp' });
    expect(shownTiers()).toEqual([['user-1', 'user-3', 'user-2']]);
    fireEvent.keyDown(item('user-3'), { key: 'ArrowDown', shiftKey: true });
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    fireEvent.click(screen.getByRole('button', { name: 'user-2 优先级 P0' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /P2/ }));
    expect(shownTiers()).toEqual([['user-1'], ['user-3'], ['user-2']]);
    save();
    await waitFor(() =>
      expect(server.requests('PUT /api/channels/batch')[0]?.body).toEqual({ updates: [{ id: 2, priority: 2, sortOrder: 0 }] }),
    );
    expect(changes()).toEqual(['PUT /api/routes/7', 'PUT /api/channels/batch']);
  });

  it('换档后焦点和展开的详情都留着，并播报新位置', async () => {
    serve([three()]);
    await openEditor('/routes?edit=7');
    const item = (name: string) => screen.getByRole('listitem', { name: new RegExp(`^${name}，`) });
    openChannel('user-3');
    item('user-3').focus();
    fireEvent.keyDown(item('user-3'), { key: 'ArrowUp' });
    expect(document.activeElement).toBe(item('user-3'));
    expect(item('user-3').getAttribute('aria-label')).toBe('user-3，P0 第 2 条，按上下方向键调整顺序');
    expect(screen.getByText('user-3 已移到 P0 第 2 条').getAttribute('role')).toBe('status');
    expect(within(item('user-3')).getByRole('button', { expanded: true, name: /^user-3/ })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'user-3 优先级 P0' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /P1/ }));
    expect(screen.getByText('user-3 已移到 P1 第 1 条')).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'user-3 优先级 P1' })));
    expect(within(item('user-3')).getByRole('button', { expanded: true, name: /^user-3/ })).toBeTruthy();
  });

  it('拖动时按 Esc 只取消拖动，不关闭抽屉', async () => {
    serve([three()]);
    await openEditor('/routes?edit=7');
    fireEvent.pointerDown(screen.getByRole('listitem', { name: /^user-1，/ }), { button: 0, pointerId: 1, clientX: 10, clientY: 10 });
    fireEvent.pointerMove(window, { pointerId: 1, clientX: 10, clientY: 40 });
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    expect(screen.getByRole('dialog', { name: '编辑路由' })).toBeTruthy();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    // 没有在拖动时，Esc 仍然关闭抽屉。
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '编辑路由' })).toBeNull());
  });

  it('同一档里换了顺序时，按新的顺序保存', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {}, 'PUT /api/channels/batch': { success: true } });
    await openEditor('/routes?edit=7');
    fireEvent.keyDown(screen.getByRole('listitem', { name: /^user-1，/ }), { key: 'ArrowDown' });
    save();
    await waitFor(() =>
      expect(server.requests('PUT /api/channels/batch')[0]?.body).toEqual({ updates: [{ id: 1, priority: 0, sortOrder: 1 }] }),
    );
  });

  it('只提交改过的通道，其余通道继续自动维护', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {}, 'PUT /api/channels/:id': {} });
    await openEditor('/routes?edit=7');
    const weight = screen.getByRole('spinbutton', { name: 'user-2 权重' });
    fireEvent.change(weight, { target: { value: '30' } });
    // 回车只表示填好了，不提交表单。
    expect(fireEvent.keyDown(weight, { key: 'Enter' })).toBe(false);
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['PUT /api/routes/7', 'PUT /api/channels/2']);
    expect(server.requests('PUT /api/channels/:id')[0]!.body).toEqual({ weight: 30 });
  });

  it('只改路由本身时不动通道', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {} });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('switch', { name: '成本优先' }));
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['PUT /api/routes/7']);
    expect(server.requests('PUT /api/routes/:id')[0]!.body).toMatchObject({ routingPreset: 'cost' });
  });

  it('移除和添加通道', async () => {
    serve([three()], {
      models: [marketplaceModel('model-a', { routeIds: [7], accounts: [marketplaceAccount({ id: 8 }), marketplaceAccount({ id: 9 })] })],
    });
    server.on({ 'PUT /api/routes/:id': {}, 'POST /api/routes/:id/channels': { id: 40 }, 'DELETE /api/channels/:id': {} });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('button', { name: '移除通道 user-3' }));
    fireEvent.click(screen.getByRole('button', { name: '添加全部 2 个可用的连接' }));
    expect(shownTiers()).toEqual([['user-1', 'user-2', 'user-8', 'user-9']]);
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(server.requests('POST /api/routes/:id/channels').map((item) => item.body)).toEqual([
      expect.objectContaining({ accountId: 8, sourceModel: 'model-a' }),
      expect.objectContaining({ accountId: 9, sourceModel: 'model-a' }),
    ]);
    expect(changes()).toContain('DELETE /api/channels/3');
  });

  it('权重随机：同一档有多条通道时才能填权重', async () => {
    serve([three()]);
    await openEditor('/routes?edit=7');
    expect(screen.getByRole('spinbutton', { name: 'user-1 权重' })).toBeTruthy();
    expect(screen.queryByRole('spinbutton', { name: 'user-3 权重' })).toBeNull();
    expect(screen.getByRole('switch', { name: '成本优先' })).toBeTruthy();
  });

  it('稳定优先：分档，不填权重', async () => {
    serve([three({ routingStrategy: 'stable_first' })]);
    await openEditor('/routes?edit=7');
    expect(screen.getByRole('button', { name: 'user-1 优先级 P0' })).toBeTruthy();
    expect(screen.queryByRole('spinbutton')).toBeNull();
    expect(screen.queryByRole('switch', { name: '成本优先' })).toBeNull();
  });

  it('轮询：不分档，也不能调整顺序', async () => {
    serve([three({ routingStrategy: 'round_robin' })]);
    await openEditor('/routes?edit=7');
    expect(screen.getAllByRole('switch', { name: /^启用通道/ })).toHaveLength(3);
    expect(screen.queryByRole('button', { name: /优先级 P/ })).toBeNull();
    expect(screen.queryByRole('spinbutton')).toBeNull();
    expect(shownTiers()).toEqual([]);
  });

  it('点开通道看到选路依据和运行情况', async () => {
    serve([three({ channels: channels(7, { id: 1, successCount: 40, failCount: 2, totalLatencyMs: 40_000, totalCost: 1.5, manualOverride: true, consecutiveFailCount: 2 }) })], {
      candidates: { 1: { reason: '按权重随机（概率≈100%）' } },
    });
    await openEditor('/routes?edit=7');
    openChannel('user-1');
    expect(screen.getByText('按权重随机（概率≈100%）')).toBeTruthy();
    expect(screen.getByText(/40 次成功/).textContent).toContain('2 次失败');
    expect(screen.getByText('1.0 s')).toBeTruthy();
    expect(screen.getByText('手动调整过，重新生成时保留')).toBeTruthy();
  });

  it('在通道里换用另一个令牌', async () => {
    const tokens = [1, 2].map((id) => ({ id, name: `令牌 ${id}`, isDefault: id === 1, enabled: true, available: true }));
    serve(
      [three({ channels: channels(7, { id: 1, tokenId: 1, token: { id: 1, name: '令牌 1', accountId: 1, enabled: true, isDefault: true } }) })],
      { models: [marketplaceModel('model-a', { routeIds: [7], accounts: [marketplaceAccount({ tokens })] })] },
    );
    server.on({ 'PUT /api/routes/:id': {}, 'PUT /api/channels/:id': {} });
    await openEditor('/routes?edit=7');
    openChannel('user-1');
    await chooseOption('使用的令牌', /令牌 2/);
    save();
    await waitFor(() => expect(server.requests('PUT /api/channels/:id')[0]?.body).toEqual({ tokenId: 2 }));
  });

  it('在通道的站点禁用模型：保留原来的名单，然后重新生成', async () => {
    serve([three()]);
    server.on({
      'GET /api/sites/:id/disabled-models': { siteId: 1, models: ['model-old'] },
      'PUT /api/sites/:id/disabled-models': {},
      'POST /api/routes/rebuild': { success: true },
    });
    await openEditor('/routes?edit=7');
    openChannel('user-1');
    fireEvent.click(screen.getByRole('button', { name: '在这个站点禁用此模型' }));
    fireEvent.click(await screen.findByRole('button', { name: '禁用模型' }));
    expect(await screen.findByText('模型已在这个站点禁用')).toBeTruthy();
    expect(server.requests('PUT /api/sites/:id/disabled-models')[0]!.body).toEqual({ models: ['model-old', 'model-a'] });
    expect(server.requests('POST /api/routes/rebuild')[0]!.body).toEqual({ refreshModels: false, wait: true });
    expect(shownTiers()).toEqual([['user-2'], ['user-3']]);
  });

  it('可以换图标', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {} });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    const icon = await screen.findByRole('combobox', { name: '图标' });
    fireEvent.keyDown(icon, { key: 'ArrowDown' });
    fireEvent.change(icon, { target: { value: '不显示' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    fireEvent.keyDown(icon, { key: 'Enter' });
    save();
    await waitFor(() => expect(server.requests('PUT /api/routes/:id')[0]?.body).toMatchObject({ displayIcon: '__route_icon_none__' }));
  });

  it('合并路由的通道只能看，要改去来源路由', async () => {
    serve([three(), route({ id: 8, modelPattern: 'fast', displayName: 'fast', routeMode: 'explicit_group', sourceRouteIds: [7], channels: three().channels })]);
    await openEditor('/routes?edit=8');
    for (const item of screen.getAllByRole('switch', { name: /^启用通道/ }))
      expect(item.getAttribute('aria-disabled') ?? String((item as HTMLButtonElement).disabled)).toBe('true');
    expect(screen.queryByRole('button', { name: /^移除通道/ })).toBeNull();
    openChannel('user-1');
    expect(screen.getByText('编辑来源路由').closest('a')?.getAttribute('href')).toBe('/routes?edit=7');
  });

  it('保存失败时保留填写的内容，再次保存不会重复新建', async () => {
    serve([three()]);
    server.on({ 'PUT /api/routes/:id': {}, 'PUT /api/channels/:id': reply(400, { message: '该令牌不支持当前模型' }) });
    await openEditor('/routes?edit=7');
    fireEvent.change(screen.getByRole('spinbutton', { name: 'user-1 权重' }), { target: { value: '50' } });
    save();
    expect((await screen.findByRole('alert')).textContent).toContain('该令牌不支持当前模型');
    expect(screen.getByRole('spinbutton', { name: 'user-1 权重' })).toHaveProperty('value', '50');
    server.on({ 'PUT /api/channels/:id': {} });
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(server.requests('POST /api/routes')).toHaveLength(0);
  });

  it('停用的路由没有计算过概率，不写占比', async () => {
    serve([three({ enabled: false })]);
    server.on({
      'POST /api/routes/decision/route-wide/batch': {
        success: true,
        decisions: { 7: { requestedModel: 'model-a', actualModel: 'model-a', matched: false, summary: [], candidates: [] } },
      },
    });
    await openEditor('/routes?edit=7');
    expect(shownTiers()).toHaveLength(2);
    expect(screen.queryByText(/%$/)).toBeNull();
  });

  it('路由已经不存在时关闭编辑器并清理地址', async () => {
    serve([three()]);
    const { address } = renderPage(<RoutesPage />, { path: '/routes?edit=99' });
    await list(1);
    await waitFor(() => expect(address()).toBe('/routes'));
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('模拟选路', () => {
  const two = route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2 }) });
  const preview = (counts: Record<string, number>, candidates?: Record<number, Candidate>) => ({
    success: true,
    snapshotAt: '2026-01-01T00:00:00Z',
    iterations: 100,
    counts,
    channelIds: { 1: 1, 2: 2 },
    decision: decisionOf(two, candidates),
  });

  it('按请求协议模拟并在通道详情显示后移原因，换协议清除旧结果', async () => {
    serve([two]);
    const reason = 'chat 协议支持情况未知，优先同协议，已后移';
    server.on({ 'POST /api/routes/preview': preview({ 2: 100 }, { 1: { reason, probability: 0 } }) });
    await openEditor('/routes?edit=7');
    await chooseOption('模拟请求协议', 'Chat Completions');
    fireEvent.click(screen.getByRole('button', { name: '模拟选路' }));
    await screen.findByText('100%');
    expect(server.requests('POST /api/routes/preview')[0]?.body).toMatchObject({ protocol: 'chat' });
    openChannel('user-1');
    expect(await screen.findByText(reason)).toBeTruthy();
    await chooseOption('模拟请求协议', 'Messages');
    expect(screen.queryByText(reason)).toBeNull();
    expect(screen.queryByText('100%')).toBeNull();
  });

  it('从菜单打开时直接给出每条通道分到的请求', async () => {
    serve([two]);
    server.on({ 'POST /api/routes/preview': preview({ 1: 70, 2: 30 }) });
    renderPage(<RoutesPage />, { path: '/routes?edit=7&tab=simulate' });
    expect(await screen.findByText('70%')).toBeTruthy();
    expect(screen.getByText('30%')).toBeTruthy();
    expect(screen.getByText(/^模拟完成/).getAttribute('role')).toBe('status');
    const requests = server.requests('POST /api/routes/preview');
    expect(requests).toHaveLength(1);
    // 预览接口拒绝不认识的字段。
    expect(requests[0]!.body).not.toHaveProperty('route.displayIcon');
  });

  it('改了草稿后旧结果不再显示', async () => {
    serve([two]);
    server.on({ 'POST /api/routes/preview': preview({ 1: 70, 2: 30 }) });
    await openEditor('/routes?edit=7&tab=simulate');
    await screen.findByText('70%');
    fireEvent.change(screen.getByRole('spinbutton', { name: 'user-1 权重' }), { target: { value: '1' } });
    expect(screen.queryByText('70%')).toBeNull();
  });

  it('没有可用通道时说明请求会失败', async () => {
    serve([two]);
    server.on({ 'POST /api/routes/preview': preview({}, { 1: { eligible: false, reason: '冷却中' }, 2: { eligible: false, reason: '通道禁用' } }) });
    await openEditor('/routes?edit=7&tab=simulate');
    expect(await screen.findByText('没有可用的通道，请求会失败')).toBeTruthy();
    expect(screen.getByText('冷却中')).toBeTruthy();
  });

  it('模拟失败时说明原因，可以再试', async () => {
    serve([two]);
    server.on({ 'POST /api/routes/preview': reply(400, { message: '模型映射不是有效的 JSON' }) });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('button', { name: '模拟选路' }));
    expect((await screen.findByRole('alert')).textContent).toContain('模型映射不是有效的 JSON');
    server.on({ 'POST /api/routes/preview': preview({ 1: 100 }) });
    fireEvent.click(screen.getByRole('button', { name: '模拟选路' }));
    expect(await screen.findByText('100%')).toBeTruthy();
  });

  it('匹配规则要先填写用哪个模型来模拟', async () => {
    serve([{ ...two, modelPattern: 'model-*' }]);
    server.on({ 'GET /api/routes/match-models': { matches: ['model-a'] }, 'POST /api/routes/preview': preview({ 1: 100 }) });
    await openEditor('/routes?edit=7');
    expect(screen.getByRole('button', { name: '模拟选路' })).toHaveProperty('disabled', true);
    const input = screen.getByRole('textbox', { name: '模拟时请求的模型' });
    fireEvent.change(input, { target: { value: 'model-a' } });
    fireEvent.keyDown(input, { key: 'Enter' });
    await waitFor(() => expect(server.requests('POST /api/routes/preview')[0]?.body).toMatchObject({ model: 'model-a' }));
    expect(changes()).toEqual(['POST /api/routes/preview']);
  });
});
