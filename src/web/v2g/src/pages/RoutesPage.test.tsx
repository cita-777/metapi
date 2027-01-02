// @vitest-environment jsdom
import { rpc, receipt, updated, saved as routeSaved, savedChannels, rebuilt } from '@/testing/routeRpc';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ManagedRoute, ManagedRouteChannel, RouteDraftPreview } from '../../../../shared/routingManagement';
import type { RouteDecisionCandidate } from '../../../../shared/tokenRouteContract';
import type { MarketplaceModel } from '../../../../shared/modelsMarketplace';
import { persistAuthSession } from '../../../authSession';
import { taskReply } from '../../../test-utils/taskEvents';
import { deferred } from '../../../test-utils/deferred';
import { chooseFromMenu, chooseOption, confirmWith, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, accountBatch, channel, route, site } from '@/testing/records';
import { routeDecision } from '@/demo/fixtures/routeDecisions';
import { marketplace, marketplaceAccount, marketplaceModel } from './models/marketplaceModel.fixture';
import './routes/RouteInspector';
import RoutesPage from './RoutesPage';

setupPageTests();

type Candidate = Partial<RouteDecisionCandidate>;

/** 服务端的判断，candidates 按通道编号改写其中几条。 */
const decisionOf = (item: Parameters<typeof routeDecision>[0], candidates: Record<number, Candidate> = {}) => {
  const decision = routeDecision(item);
  return {
    ...decision,
    candidates: decision.candidates.map((entry) => ({ ...entry, ...candidates[entry.channelId] })),
  };
};

/** 服务端按编辑到一半的内容计算占比。 */
function previewOf({ route: draft, model, iterations }: RouteDraftPreview, routes: ManagedRoute[], candidates?: Record<number, Candidate>) {
  const saved = routes.find((item) => item.id === draft.id)?.channels ?? [];
  const channelIds: Record<number, number | string> = {};
  const channels =
    draft.routeMode === 'explicit_group'
      ? saved
      : draft.channels.map((entry, index) => {
          const id = typeof entry.id === 'number' ? entry.id : -(index + 1);
          channelIds[id] = entry.id;
          return { ...(saved.find((item) => item.id === id) ?? channel()), ...entry, id };
        });
  const decision = decisionOf({ modelPattern: model, routingStrategy: draft.routingStrategy ?? 'weighted', channels }, candidates);
  const counts = Object.fromEntries(
    decision.candidates.map(({ channelId, probability }) => [channelIds[channelId] ?? channelId, Math.round((probability / 100) * iterations)]),
  );
  return rpc({ snapshotAt: '2026-01-01T00:00:00Z', iterations, counts, decision, channelIds });
}

/** 准备页面打开时读取的接口。candidates 按通道编号写服务端的判断。 */
function serve(
  routes: ManagedRoute[],
  { models = [], candidates = {} }: { models?: MarketplaceModel[]; candidates?: Record<number, Candidate> } = {},
) {
  server.on({
    'GET /api/trpc/routes.list': routes,
    'GET /api/trpc/routes.defaults': { preset: 'balanced' },
    'GET /api/accounts': { accounts: [] },
    'GET /api/trpc/catalog.models': marketplace(models),
    'GET /api/trpc/catalog.candidates': { models: {}, modelsWithoutToken: {}, modelsMissingTokenGroups: {}, endpointTypesByModel: {} },
    'POST /api/trpc/routes.decisions': rpc({
      decisions: Object.fromEntries(routes.map((item) => [item.id, decisionOf(item, candidates)])),
    }),
    'POST /api/trpc/routes.preview': ({ body }: { body: RouteDraftPreview }) => previewOf(body, routes, candidates),
    'GET /api/trpc/routes.channels': ({ query }: { query: URLSearchParams }) =>
      rpc(routes.find(item => item.id === Number(query.get('input')))?.channels ?? []),
  });
}

const channels = (routeId: number, ...values: Partial<ManagedRouteChannel>[]) =>
  values.map((value) => channel({ routeId, ...value }));

/** 修改类的请求。计算占比也用 POST，不算在内。 */
const changes = () => server.writes().filter((item) => !/routes\.(decisions|preview|matchModels)$/.test(item));

const rowNames = () =>
  screen
    .queryAllByRole('switch', { name: /^启用路由 / })
    .map((item) => item.getAttribute('aria-label')!.replace('启用路由 ', ''));
const list = (count: number) => waitFor(() => {
  const names = rowNames();
  expect(names).toHaveLength(count);
  return names;
});

async function openFilter(group: string) {
  fireEvent.click(screen.getByRole('button', { name: '筛选', expanded: false }));
  const options = within(await screen.findByRole('group', { name: group }));
  return (name: string | RegExp) => fireEvent.click(options.getByRole('button', { name }));
}

const power = (name: string) => screen.getByRole('switch', { name: `启用路由 ${name}` });
const isOn = (name: string) => power(name).getAttribute('aria-checked') === 'true';
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const pick = (...names: string[]) => {
  for (const name of names) fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));
};
const isPicked = (name: string) =>
  screen.getByRole('checkbox', { name: `选择 ${name}` }).getAttribute('aria-checked') === 'true';

// 从地址直达编辑器时，等接口回包和懒加载的抽屉一起渲染完。
const renderEditor = (path: string, width?: number) => act(async () => renderPage(<RoutesPage />, { path, width }));

async function openEditor(path: string) {
  const view = await renderEditor(path);
  const editor = within(await screen.findByRole('dialog'));
  await editor.findByRole('group', { name: '通道' });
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
    expect(await list(5)).toEqual(['claude-b', 'fast', 'gpt-a', 'empty', 'gemini-all']);
    const sort = await openFilter('排序');
    sort('通道最多');
    expect(rowNames()[0]).toBe('gpt-a');
    sort('可用通道最少');
    expect(rowNames()[0]).toBe('empty');
    sort('名称 Z–A');
    expect(rowNames()).toEqual(['gpt-a', 'gemini-all', 'fast', 'empty', 'claude-b']);
  });

  it('分段列出要处理的路由', async () => {
    serve([...routes, route({ id: 6, modelPattern: 'other', channels: channels(6, { id: 9 }) })]);
    renderPage(<RoutesPage />);
    await list(6);
    const views = within(screen.getByRole('group', { name: '路由状态' }));
    fireEvent.click(views.getByRole('button', { name: /没有可用通道/ }));
    expect(rowNames()).toEqual(['empty']);
    expect(screen.getByRole('listitem').textContent).toContain('还没有通道');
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
    const { container } = renderPage(<RoutesPage />);
    await list(5);
    const select = await openFilter(group);
    select(option);
    expect(rowNames()).toEqual(names);
    fireEvent.click(within(container).getByRole('button', { name: `清除${group}筛选` }));
    expect(rowNames()).toHaveLength(5);
  });

  it('知道模型支持哪些接口时，可以按接口筛选', async () => {
    serve(routes, {
      models: [marketplaceModel('claude-b', { supportedEndpointTypes: ['anthropic'], routeIds: [2] }),
        marketplaceModel('gpt-a', { supportedEndpointTypes: ['openai'], routeIds: [1] })],
    });
    renderPage(<RoutesPage />);
    await list(5);
    const select = await openFilter('接口');
    select(/Messages/);
    expect(rowNames()).toEqual(['claude-b']);
  });

  it('?model= 只显示能调用这个模型的路由，清除后显示全部', async () => {
    serve(routes, { models: [marketplaceModel('gpt-a', { routeIds: [1, 4] })] });
    const { address } = renderPage(<RoutesPage />, { path: '/routes?model=gpt-a' });
    expect(await list(2)).toEqual(['fast', 'gpt-a']);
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
    server.on({ 'GET /api/trpc/routes.list': reply(500, { message: '数据库暂时不可用' }) });
    renderPage(<RoutesPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('数据库暂时不可用');
    server.on({ 'GET /api/trpc/routes.list': routes });
    fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
    await list(5);
  });
});

describe('路由操作', () => {
  const one = route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }) });

  it('一拨就显示结果；没有停用时弹回来，原因写在这一行，可以重试', async () => {
    serve([one]);
    server.on({ 'POST /api/trpc/routes.setEnabled': reply(500, { message: '数据库正忙' }) });
    renderPage(<RoutesPage />);
    await list(1);
    fireEvent.click(power('model-a'));
    expect(isOn('model-a')).toBe(false);
    expect((await screen.findByRole('alert')).textContent).toContain('没有停用：数据库正忙');
    expect(isOn('model-a')).toBe(true);
    server.on({ 'POST /api/trpc/routes.setEnabled': rpc(receipt([updated(7)])) });
    press('重试');
    expect(isOn('model-a')).toBe(false);
    await waitFor(() =>
      expect(server.requests('POST /api/trpc/routes.setEnabled').map(({ body }) => body)).toEqual([{ ids: [7], enabled: false }, { ids: [7], enabled: false }]),
    );
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('刚启用的路由留在“已停用”里，换了分段再回来才归位', async () => {
    const routes = [2, 3, 4, 5, 6, 8].map((id) =>
      route({ id, modelPattern: `model-${id}`, enabled: id !== 8, channels: channels(id, { id }) }),
    );
    serve(routes);
    server.on({ 'POST /api/trpc/routes.setEnabled': () => { routes[5] = { ...routes[5]!, enabled: true }; return rpc(receipt([updated(8)])); } });
    renderPage(<RoutesPage />, { path: '/routes?view=disabled' });
    await list(1);
    const segment = (name: RegExp) =>
      within(screen.getByRole('group', { name: '路由状态' })).getByRole('button', { name });
    const disabled = segment(/已停用/);
    fireEvent.click(power('model-8'));
    expect(isOn('model-8')).toBe(true);
    await waitFor(() => expect(server.requests('GET /api/trpc/routes.list').length).toBeGreaterThan(1));
    expect(rowNames()).toEqual(['model-8']);
    expect(disabled.textContent).toContain('0');
    fireEvent.click(segment(/全部/));
    expect(rowNames()).toHaveLength(6);
    // 已经没有停用的路由，这一段随之收起。
    expect(disabled.isConnected).toBe(false);
  });

  it('批量停用只发送需要修改的路由，成功后提示总数', async () => {
    const routes = [one, route({ id: 8, modelPattern: 'model-b' }), route({ id: 9, modelPattern: 'model-c', enabled: false })];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.setEnabled': ({ body }: { body: { ids: number[]; enabled: boolean } }) => {
        for (const [index, item] of routes.entries())
          if (body.ids.includes(item.id)) routes[index] = { ...item, enabled: body.enabled };
        return rpc(receipt(body.ids.map(updated)));
      },
    });
    renderPage(<RoutesPage />);
    await list(3);
    const shown = () => ['model-a', 'model-b', 'model-c'].map(isOn);
    press('批量选择');
    pick('model-a', 'model-b', 'model-c');
    press('停用');
    expect(shown()).toEqual([false, false, false]);
    expect(await screen.findByText('已停用 3 条路由')).toBeTruthy();
    expect(['model-a', 'model-b', 'model-c'].map(isPicked)).toEqual([false, false, false]);
    expect(server.requests('POST /api/trpc/routes.setEnabled').map(({ body }) => body)).toEqual([
      { ids: [7, 8], enabled: false },
    ]);
  });

  it('混合回执只保留写入失败的选择，重试同步只处理派生路由，成功后撤下提示', async () => {
    const routes = [one, route({ id: 8, modelPattern: 'model-b' }), route({ id: 9, modelPattern: 'model-*' })];
    serve(routes);
    const retry = 'POST /api/trpc/routes.retrySync';
    const syncFailed = { id: 7, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed' } as const;
    server.on({
      'POST /api/trpc/routes.setEnabled': () => {
        routes[0] = { ...one, enabled: false };
        return rpc(receipt([syncFailed, { id: 8, write: 'failed', reason: 'routeNotFound', sync: 'notRequired' }], [9]));
      },
      [retry]: rpc(receipt([{ id: 9, write: 'unchanged', sync: 'failed', syncReason: 'channelSyncFailed' }]).result),
    });
    renderPage(<RoutesPage />);
    await list(3);
    press('批量选择');
    pick('model-a', 'model-b');
    press('停用');
    const button = await screen.findByRole('button', { name: '重试同步' });
    expect(button.closest('[role=alert]')?.textContent).toContain('model-*');
    await waitFor(() => expect(['model-a', 'model-b'].map(isPicked)).toEqual([false, true]));
    expect(['model-a', 'model-b'].map(isOn)).toEqual([false, true]);
    fireEvent.click(button);
    expect(await screen.findByText('部分通道仍未同步，请重试')).toBeTruthy();
    server.on({ [retry]: rpc(receipt([{ id: 9, write: 'unchanged', sync: 'succeeded' }]).result) });
    press('重试同步');
    await waitFor(() => expect(screen.queryByRole('button', { name: '重试同步' })).toBeNull());
    expect(screen.queryByText('部分通道仍未同步，请重试')).toBeNull();
    expect(server.requests(retry).map(request => request.body)).toEqual([{ ids: [9] }, { ids: [9] }]);
    expect(changes()).toEqual(['POST /api/trpc/routes.setEnabled', retry, retry]);
    expect(isPicked('model-b')).toBe(true);
  });

  it.each(['succeeded', 'patternRouteNotFound'] as const)('重试返回 %s 时只清掉本轮确认的目标，保留同一路由的新失败', async (outcome) => {
    const retry = 'POST /api/trpc/routes.retrySync';
    const first = deferred<void>();
    const failed = (id: number) => ({ id, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed' } as const);
    const done = (id: number) => ({ id, write: 'unchanged', sync: 'succeeded' } as const);
    const routes = [one, route({ id: 8, modelPattern: 'model-b', channels: channels(8, { id: 2 }) })];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.setEnabled': () => {
        routes[0] = { ...one, enabled: false };
        return rpc(receipt([failed(7)], [20, 21]));
      },
      [retry]: async () => {
        await first.promise;
        return rpc(receipt([
          outcome === 'succeeded' ? done(20) : { id: 20, write: 'failed', sync: 'notRequired', reason: outcome },
          done(21),
        ]).result);
      },
      'POST /api/trpc/routes.update': routeSaved,
      'POST /api/trpc/routes.updateChannels': rpc(receipt([failed(2)], [20])),
    });
    await act(async () => { renderPage(<RoutesPage />, { path: '/routes' }); });
    await list(2);
    await act(async () => { fireEvent.click(power('model-a')); });
    const alert = await screen.findByRole('alert');
    fireEvent.click(within(alert).getByRole('button', { name: '重试同步' }));
    try {
      await waitFor(() => expect(server.requests(retry)[0]?.body).toEqual({ ids: [20, 21] }));
      await act(async () => { press(/^model-b/); });
      const editor = within(await screen.findByRole('dialog'));
      fireEvent.click(await editor.findByRole('switch', { name: '启用通道 user-2' }));
      await act(async () => { fireEvent.click(editor.getByRole('button', { name: '保存更改' })); });
      await screen.findByText('路由已保存');
    } finally {
      await act(async () => first.resolve());
    }
    const current = screen.getByRole('alert');
    const button = within(current).getByRole('button', { name: '重试同步' });
    expect(current.textContent).toContain('#20');
    expect(current.textContent).not.toContain('#21');
    expect(screen.queryByText('部分路由已移除或不再需要同步')).toBeNull();
    server.on({ [retry]: rpc(receipt([done(20)]).result) });
    await act(async () => { fireEvent.click(button); });
    expect(screen.queryByRole('button', { name: '重试同步' })).toBeNull();
    expect(server.requests(retry).map(({ body }) => body)).toEqual([{ ids: [20, 21] }, { ids: [20] }]);
  });

  it('重试期间切换会话，旧会话的失败和迟到提示不带到新会话', async () => {
    const retry = 'POST /api/trpc/routes.retrySync';
    const pending = deferred<void>();
    serve([one]);
    server.on({
      'POST /api/trpc/routes.setEnabled': rpc(receipt([{ id: 7, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed' }], [20])),
      [retry]: async () => {
        await pending.promise;
        return rpc(receipt([{ id: 20, write: 'failed', sync: 'notRequired', reason: 'patternRouteNotFound' }]).result);
      },
    });
    renderPage(<RoutesPage />);
    await list(1);
    fireEvent.click(power('model-a'));
    fireEvent.click(await screen.findByRole('button', { name: '重试同步' }));
    await waitFor(() => expect(server.requests(retry)).toHaveLength(1));
    await act(async () => {
      persistAuthSession(undefined, 'another-session');
      pending.resolve();
    });
    await list(1);
    expect(screen.queryByRole('button', { name: '重试同步' })).toBeNull();
    expect(screen.queryByText('部分路由已移除或不再需要同步')).toBeNull();
  });

  const valid = receipt([updated(7), updated(8)]);
  it.each([
    receipt([updated(7)]),
    receipt([updated(7), updated(8), updated(9)]),
    receipt([updated(8), updated(7)]),
    { ...valid, result: { ...valid.result, items: [updated(7), updated(7)] } },
    { ...valid, result: { ...valid.result, items: [updated(7), { ...updated(8), reason: 'routeNotFound' }] } },
    { ...valid, retryRouteIds: [42] },
    { updatedCount: 2 },
  ])('批量停用回执为 %j 时保留选择，回读后只重试未停用的路由', async invalid => {
    const reason = '无法确认写入结果，请重新读取并核对';
    const routes = [one, route({ id: 8, modelPattern: 'model-b' })];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.setEnabled': () => {
        routes[0] = { ...one, enabled: false };
        return rpc(invalid);
      },
    });
    renderPage(<RoutesPage />);
    await list(2);
    press('批量选择');
    pick('model-a', 'model-b');
    press('停用');
    expect((await screen.findByRole('alert')).textContent).toContain(reason);
    expect(screen.queryByText('已停用 2 条路由')).toBeNull();
    await waitFor(() => expect(['model-a', 'model-b'].map(isOn)).toEqual([false, true]));
    expect(['model-a', 'model-b'].map(isPicked)).toEqual([true, true]);
    server.on({ 'POST /api/trpc/routes.setEnabled': () => { routes[1] = { ...routes[1]!, enabled: false }; return rpc(receipt([updated(8)])); } });
    press('停用');
    await waitFor(() => expect(changes()).toEqual(['POST /api/trpc/routes.setEnabled', 'POST /api/trpc/routes.setEnabled']));
    await waitFor(() => expect(['model-a', 'model-b'].map(isPicked)).toEqual([false, false]));
  });

  it('连接按“连接”页的名称显示', async () => {
    serve([one]);
    server.on({ 'GET /api/accounts': { accounts: [account({ id: 1, displayName: '主力' })] } });
    const { editor } = await openEditor('/routes?edit=7');
    expect(editor.getByRole('switch', { name: '启用通道 主力' })).toBeTruthy();
    expect(editor.queryByText('user-1')).toBeNull();
  });

  it('手机上没有开关，在菜单里停用', async () => {
    serve([one]);
    server.on({ 'POST /api/trpc/routes.setEnabled': rpc(receipt([updated(7)])) });
    renderPage(<RoutesPage />, { width: 390 });
    await screen.findByRole('button', { name: '更多操作 model-a' });
    await chooseFromMenu('model-a', '停用');
    await waitFor(() => expect(server.requests('POST /api/trpc/routes.setEnabled')[0]?.body).toEqual({ ids: [7], enabled: false }));
  });

  it('复制后接着打开新的一条', async () => {
    const routes = [one];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.copy': () => {
        routes.push(route({ id: 8, modelPattern: 'model-a', displayName: 'model-a 副本', channels: channels(8, { id: 2 }) }));
        return rpc({ id: 8 });
      },
    });
    const { address } = renderPage(<RoutesPage />, { path: '/routes' });
    await list(1);
    await chooseFromMenu('model-a', '复制');
    expect(await screen.findByText('路由已复制')).toBeTruthy();
    const editor = within(await screen.findByRole('dialog', { name: 'model-a 副本' }));
    expect(editor.getByText('model-a 副本')).toBeTruthy();
    expect(address()).toBe('/routes?edit=8');
    expect(changes()).toEqual(['POST /api/trpc/routes.copy']);
  });

  it('删除前要确认；服务器拒绝时说明原因', async () => {
    serve([one]);
    server.on({ 'POST /api/trpc/routes.remove': reply(409, { message: '路由正在使用' }) });
    renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '删除');
    expect(changes()).toEqual([]);
    await confirmWith('删除路由');
    expect((await screen.findByRole('alert')).textContent).toContain('路由正在使用');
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
    server.on({ 'POST /api/trpc/routes.clearCooldown': rpc({ clearedChannels: 1 }) });
    renderPage(<RoutesPage />);
    await list(2);
    fireEvent.click(screen.getByRole('button', { name: '更多操作 model-b' }));
    await screen.findByRole('menuitem', { name: '编辑' });
    expect(screen.queryByRole('menuitem', { name: '清除冷却' })).toBeNull();
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    await chooseFromMenu('model-a', '清除冷却');
    expect(await screen.findByText('冷却已清除')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.clearCooldown']);
  });

  it('共享池只有部分成员冷却时也能从路由清除，并提示影响范围', async () => {
    serve([route({ ...one, channels: channels(7, {
      oauthRouteUnitId: 8,
      routeUnit: {
        id: 8, name: 'Pool', strategy: 'round_robin', memberCount: 2,
        members: [
          { accountId: 1, username: 'A', siteName: 'test', cooldownUntil: null },
          { accountId: 2, username: 'B', siteName: 'test', cooldownUntil: '2099-01-01T00:00:00Z' },
        ],
      },
    }) })]);
    server.on({ 'POST /api/trpc/routes.clearCooldown': rpc({ clearedChannels: 1 }) });
    renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '清除冷却（含共享池）');
    expect(await screen.findByText('冷却已清除')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.clearCooldown']);
  });

  it('查看模型跳到模型详情', async () => {
    serve([one], { models: [marketplaceModel('model-a', { routeIds: [7] })] });
    const { address } = renderPage(<RoutesPage />);
    await list(1);
    await chooseFromMenu('model-a', '查看模型');
    expect(address()).toBe('/models?inspect=model-a');
  });

  it('批量修改调度方式，做完后取消选择', async () => {
    serve([one, route({ id: 8, modelPattern: 'model-b' }), route({ id: 9, modelPattern: 'model-c' })]);
    server.on({ 'POST /api/trpc/routes.update': routeSaved });
    renderPage(<RoutesPage />);
    await list(3);
    press('批量选择');
    pick('model-a', 'model-b');
    press('调度方式');
    fireEvent.click(await screen.findByRole('menuitem', { name: '稳定优先' }));
    expect(await screen.findByText('调度方式已改为稳定优先')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.update']);
    expect(server.requests('POST /api/trpc/routes.update')[0]!.body).toEqual({ id: 7, routingStrategy: 'stable_first', expectedUpdatedAt: one.updatedAt });
    expect(['model-a', 'model-b'].map(isPicked)).toEqual([false, false]);
  });

  it.each([false, true])('批量调整调度方式先改独享来源，再改合并路由（来源被他人修改 %s）', async (conflict) => {
    type StrategyUpdate = { id: number; routingStrategy: ManagedRoute['routingStrategy']; expectedUpdatedAt: string | null };
    const a = route({ id: 7, modelPattern: 'model-a' });
    const b = route({ id: 9, modelPattern: 'model-b' });
    const group = (id: number, source: ManagedRoute) => route({
      id, modelPattern: `group-${id}`, displayName: `group-${id}`, routeMode: 'explicit_group', sourceRouteIds: [source.id],
    });
    const routes = [group(12, b), b, group(10, a), a];
    const version = a.updatedAt;
    const changed = '2026-01-02T00:00:00.000Z';
    const update = 'POST /api/trpc/routes.update';
    serve(routes);
    server.on({
      [update]: ({ body }: { body: StrategyUpdate }) => {
        const target = routes.find(row => row.id === body.id)!;
        if (body.expectedUpdatedAt !== target.updatedAt) {
          return rpc({ ...receipt([{ id: target.id, write: 'failed', reason: 'routeChanged', sync: 'notRequired' }]), updatedAt: null });
        }
        // 合并路由会把仍用默认策略的独享来源一起改掉，同时推进它的版本。
        for (const source of routes.filter(row => target.sourceRouteIds.includes(row.id))) {
          if (source.routingStrategy === 'weighted') {
            source.routingStrategy = body.routingStrategy;
            source.updatedAt = changed;
          }
        }
        target.routingStrategy = body.routingStrategy;
        target.updatedAt = changed;
        return routeSaved({ body });
      },
    });
    renderPage(<RoutesPage />);
    await list(4);
    press('批量选择');
    const names = routes.map(row => row.modelPattern);
    pick(...names);
    if (conflict) {
      a.routingStrategy = 'round_robin';
      a.updatedAt = changed;
    }
    press('调度方式');
    fireEvent.click(await screen.findByRole('menuitem', { name: '稳定优先' }));
    await waitFor(() => expect(server.requests(update)).toHaveLength(4));
    expect(server.requests(update).map(request => request.body)).toEqual(
      [9, 7, 12, 10].map(id => ({ id, routingStrategy: 'stable_first', expectedUpdatedAt: version })),
    );
    if (conflict) {
      const alert = await screen.findByRole('alert');
      expect(alert.textContent).toContain('model-a');
      expect(alert.textContent).toContain('路由已变更');
    } else {
      await screen.findByText('调度方式已改为稳定优先');
    }
    await waitFor(() => expect(names.map(isPicked)).toEqual([false, false, false, conflict]));
    expect(a.routingStrategy).toBe(conflict ? 'round_robin' : 'stable_first');
  });

  it.each([200, 409])('批量删除遇到 HTTP %i 失败回执，写明原因并继续选中未删除的路由', async (status) => {
    const source = route({ id: 8, modelPattern: 'model-b' });
    const group = route({ ...one, displayName: 'model-a', routeMode: 'explicit_group', sourceRouteIds: [8], channels: source.channels });
    const routes = [group, source, route({ id: 9, modelPattern: 'model-c' })];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.remove': ({ body }: { body: { id: number } }) => {
        if (body.id === 8) return status === 409 ? reply(status, { message: '路由正在使用' })
          : rpc(receipt([{ id: 8, write: 'failed', sync: 'notRequired', reason: 'routeChanged' }]));
        routes.splice(routes.findIndex(({ id }) => id === body.id), 1);
        return rpc(receipt([updated(body.id)]));
      },
    });
    renderPage(<RoutesPage />);
    await list(3);
    press('批量选择');
    pick('model-a', 'model-b');
    press('删除');
    fireEvent.click(await screen.findByRole('button', { name: '删除路由' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('model-b');
    expect(alert.textContent).toContain(status === 409 ? '路由正在使用' : '路由已变更');
    expect(await list(2)).toEqual(['model-b', 'model-c']);
    expect(['model-b', 'model-c'].map(isPicked)).toEqual([true, false]);
    expect(changes()).toEqual(['POST /api/trpc/routes.remove', 'POST /api/trpc/routes.remove']);
    expect(server.requests('POST /api/trpc/routes.remove').map(request => request.body)).toMatchObject([{ id: 7 }, { id: 8 }]);
  });

  it('缺少令牌的连接列在菜单里，可以直接去添加', async () => {
    serve([one]);
    server.on({
      'GET /api/trpc/catalog.candidates': {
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
      'GET /api/trpc/sites.disabledModels': { siteId: 1, models: ['model-old'] },
      'GET /api/trpc/sites.availableModels': { siteId: 1, models: ['model-a', 'model-old'] },
      'POST /api/trpc/sites.replaceDisabledModels': { siteId: 1, models: [] },
      'POST /api/trpc/routes.rebuild': rebuilt,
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
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[0]!.body).toEqual({ siteId: 1, scope: 'all', models: [] });
    expect(changes()).toEqual(['POST /api/trpc/sites.replaceDisabledModels', 'POST /api/trpc/routes.rebuild']);
  });
});

describe('没有路由时', () => {
  it('有连接时可以按现有连接生成', async () => {
    serve([], { models: [marketplaceModel('model-a')] });
    server.on({
      'POST /api/trpc/routes.refreshAndRebuild': rpc({ taskId: 'rebuild', reused: false }),
      'GET /api/trpc/tasks.watch': taskReply('rebuild', { result: { refresh: [] } }),
    });
    renderPage(<RoutesPage />);
    fireEvent.click(await screen.findByRole('button', { name: '按现有连接生成' }));
    expect(await screen.findByText('路由已重新生成')).toBeTruthy();
    expect(server.requests('POST /api/trpc/routes.refreshAndRebuild')[0]!.body).toEqual({});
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
  const acceptCreation = (routes: ManagedRoute[], saved: Partial<ManagedRoute>) => {
    server.on({
      'POST /api/trpc/routes.create': ({ body }: { body: { enabled: boolean } }) => {
        routes.push(route({ id: 20, channels: [], ...saved, enabled: body.enabled }));
        return rpc(receipt([updated(20)]));
      },
    });
  };
  const createEditor = async (path = '/routes?create=1') => {
    const { address } = await renderEditor(path);
    const editor = within(await screen.findByRole('dialog', { name: '新建路由' }));
    return { address, editor };
  };
  const create = () => act(async () => { press('创建路由'); });
  const mode = (editor: ReturnType<typeof within>, name: string) =>
    fireEvent.click(editor.getByRole('tab', { name }));

  it.each([
    ['cost', '成本优先'], ['stable', '稳定优先'], ['balanced', '权重随机'],
  ])('按服务端返回的 %s 预选调度方式', async (preset, name) => {
    serve([]);
    server.on({ 'GET /api/trpc/routes.defaults': { preset } });
    const { editor } = await createEditor('/routes?create=1&model=model-a');
    expect(editor.getByRole('tab', { name, selected: true })).toBeTruthy();
  });

  it('新建时读不到默认预设，仍能查看和修改已有路由的通道', async () => {
    serve([route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2 }) })]);
    server.on({
      'GET /api/trpc/routes.defaults': reply(500, { error: { message: '服务器内部错误（HTTP 500），请稍后重试' } }),
      'POST /api/trpc/routes.update': routeSaved,
      'POST /api/trpc/routes.updateChannels': savedChannels,
    });
    renderPage(<RoutesPage />, { path: '/routes' });
    await list(1);
    expect(server.requests('GET /api/trpc/routes.defaults')).toHaveLength(0);
    press('新建路由');
    expect((await screen.findByRole('alert')).textContent).toContain('HTTP 500');
    press('关闭新建路由的默认偏好');
    await list(1);
    await chooseFromMenu('model-a', '编辑');
    const editor = within(await screen.findByRole('dialog', { name: 'model-a' }));
    fireEvent.change(await editor.findByRole('spinbutton', { name: 'user-1 权重' }), { target: { value: '30' } });
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
    expect(server.requests('GET /api/trpc/routes.defaults')).toHaveLength(1);
  });

  it('读不到默认预设时阻止创建，只重试预设查询并采用恢复后的值', async () => {
    serve([]);
    server.on({ 'GET /api/trpc/routes.defaults': reply(500, { error: { message: '服务器内部错误（HTTP 500），请稍后重试' } }) });
    renderPage(<RoutesPage />, { path: '/routes?create=1&model=model-a' });
    const alert = await screen.findByRole('alert');
    expect(screen.queryByRole('button', { name: '创建路由' })).toBeNull();
    server.on({ 'GET /api/trpc/routes.defaults': { preset: 'stable' } });
    fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
    const editor = within(await screen.findByRole('dialog', { name: '新建路由' }));
    expect(editor.getByRole('tab', { name: '稳定优先', selected: true })).toBeTruthy();
    expect(server.requests('GET /api/trpc/routes.defaults')).toHaveLength(2);
    expect(server.requests('GET /api/trpc/routes.list')).toHaveLength(1);
    expect(server.requests('GET /api/accounts')).toHaveLength(1);
    expect(changes()).toEqual([]);
  });

  it('从模型广场带入模型，创建后打开服务端匹配的通道，再按真实通道 ID 调整权重', async () => {
    const routes: ManagedRoute[] = [];
    serve(routes, { models: [marketplaceModel('model-a')] });
    acceptCreation(routes, { modelPattern: 'model-a', channels: channels(20, { id: 8 }, { id: 9 }) });
    server.on({ 'POST /api/trpc/routes.update': routeSaved, 'POST /api/trpc/routes.updateChannels': savedChannels });
    const { address, editor } = await createEditor('/routes?create=1&model=model-a');
    expect(editor.getByText('保存后可调整自动匹配的通道')).toBeTruthy();
    expect(editor.getByRole('switch', { name: /^创建后立即启用/, checked: true })).toBeTruthy();
    expect(editor.queryByRole('group', { name: '通道' })).toBeNull();
    expect(server.requests('POST /api/trpc/routes.preview')).toEqual([]);
    await create();
    const saved = within(await screen.findByRole('dialog', { name: 'model-a' }));
    expect(await screen.findByText('路由已创建')).toBeTruthy();
    expect(address()).toBe('/routes?edit=20');
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).toMatchObject({ modelPattern: 'model-a', routeMode: 'pattern', enabled: true });
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
    fireEvent.change(saved.getByRole('spinbutton', { name: 'user-9 权重' }), { target: { value: '30' } });
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.create', 'POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
  });

  it('英文窄屏下可先停用再创建，调整自动匹配的通道也不会启用路由', async () => {
    localStorage.setItem('app_language', 'en');
    const routes: ManagedRoute[] = [];
    serve(routes, { models: [marketplaceModel('model-a')] });
    acceptCreation(routes, { modelPattern: 'model-a', channels: channels(20, { id: 8 }, { id: 9 }) });
    server.on({ 'POST /api/trpc/routes.update': routeSaved, 'POST /api/trpc/routes.updateChannels': savedChannels });
    await renderEditor('/routes?create=1&model=model-a', 375);
    const editor = within(await screen.findByRole('dialog', { name: 'New route' }));
    fireEvent.click(editor.getByRole('switch', { name: /^Enable on creation/, checked: true }));
    expect(changes()).toEqual([]);
    await act(async () => { fireEvent.click(editor.getByRole('button', { name: 'Create route' })); });
    const saved = within(await screen.findByRole('dialog', { name: 'model-a' }));
    expect(saved.queryByRole('switch', { name: /^Enable on creation/ })).toBeNull();
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).toMatchObject({ modelPattern: 'model-a', enabled: false });
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).not.toHaveProperty('channels');
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
    fireEvent.click(saved.getByRole('switch', { name: 'Enable channel user-9', checked: true }));
    fireEvent.click(await saved.findByRole('button', { name: 'Save changes' }));
    await screen.findByText('Route saved');
    expect(server.requests('POST /api/trpc/routes.update')[0]!.body).toMatchObject({ enabled: false });
    expect(server.requests('POST /api/trpc/routes.updateChannels')[0]!.body).toMatchObject({ updates: [{ id: 9, enabled: false }] });
    expect(changes()).toEqual(['POST /api/trpc/routes.create', 'POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
    expect(await screen.findByRole('switch', { name: 'Enable route model-a', checked: false })).toBeTruthy();
  });

  it('带入已有路由的模型，没改动时可以直接打开已有路由', async () => {
    serve([route({ id: 7, modelPattern: 'model-a' })]);
    const { address } = await renderEditor('/routes?create=1&model=model-a');
    fireEvent.click(await screen.findByRole('link', { name: '打开已有的路由' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(address()).toBe('/routes?edit=7');
    expect(changes()).toEqual([]);
  });

  it('打开已有路由前先确认，可以继续编辑新草稿，也可以放弃后跳转', async () => {
    serve([route({ id: 7, modelPattern: 'model-a' })], { models: [marketplaceModel('model-a')] });
    const path = '/routes?create=1';
    const { address, editor } = await createEditor(path);
    await chooseOption('选择目标模型', /model-a/);
    mode(editor, '稳定优先');
    const openExisting = () => fireEvent.click(editor.getByRole('link', { name: '打开已有的路由' }));
    openExisting();
    expect(address()).toBe(path);
    await confirmWith('继续编辑');
    expect(editor.getByRole('tab', { name: '稳定优先', selected: true })).toBeTruthy();
    openExisting();
    await confirmWith('不保存');
    expect(address()).toBe('/routes?edit=7');
    expect(changes()).toEqual([]);
  });

  it('新建时切换模型只改路由草稿，不预排或编辑通道', async () => {
    const routes: ManagedRoute[] = [];
    serve(routes, { models: [marketplaceModel('model-a'), marketplaceModel('model-b')] });
    acceptCreation(routes, { modelPattern: 'model-b' });
    const { editor } = await createEditor();
    await chooseOption('选择目标模型', /model-a/);
    await chooseOption('选择目标模型', /model-b/);
    expect(editor.queryByRole('combobox', { name: '添加通道' })).toBeNull();
    expect(editor.queryByRole('switch', { name: /^启用通道/ })).toBeNull();
    expect(server.requests('POST /api/trpc/routes.preview')).toEqual([]);
    await create();
    await screen.findByRole('dialog', { name: 'model-b' });
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).toMatchObject({ modelPattern: 'model-b', enabled: true });
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('离开确认里保存后仍打开之前选好的路由', async () => {
    const routes = [route({ id: 7, modelPattern: 'model-a', displayName: '已有路由' })];
    serve(routes, { models: [marketplaceModel('model-a')] });
    acceptCreation(routes, { modelPattern: 'model-a' });
    const { address } = await createEditor();
    await chooseOption('选择目标模型', /model-a/);
    fireEvent.click(await screen.findByRole('link', { name: '打开已有的路由' }));
    await confirmWith('保存');
    await screen.findByRole('dialog', { name: '已有路由' });
    expect(address()).toBe('/routes?edit=7');
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('关闭新建面板时选择保存，确认按钮失焦仍回到列表', async () => {
    const routes: ManagedRoute[] = [];
    serve(routes);
    acceptCreation(routes, { modelPattern: 'model-a' });
    const { address, editor } = await createEditor('/routes?create=1&model=model-a');
    mode(editor, '稳定优先');
    press('关闭新建路由');
    const confirm = within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' });
    confirm.blur();
    fireEvent.click(confirm);
    expect(await screen.findByText('路由已创建')).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /新建路由|model-a/ })).toBeNull());
    expect(address()).toBe('/routes');
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('等待保存时更换登录身份，不用新会话提交原草稿', async () => {
    serve([]);
    const path = '/routes?create=1&model=model-a';
    const { address } = await createEditor(path);
    await act(async () => {
      press('创建路由');
      persistAuthSession(undefined, 'another-session');
    });
    await screen.findByRole('dialog', { name: '新建路由' });
    expect(address()).toBe(path);
    expect(changes()).toEqual([]);
    expect(screen.queryByText(/路由已创建/)).toBeNull();
  });

  it('离开时保存，回读期间更换登录身份，不提示也不跳到旧会话的目标', async () => {
    const routes = [route({ id: 7, modelPattern: 'model-a', displayName: '已有路由' })];
    const reading = deferred<ManagedRoute[]>();
    serve(routes);
    server.on({
      'POST /api/trpc/routes.create': () => {
        server.on({ 'GET /api/trpc/routes.list': async () => rpc(await reading.promise) });
        return rpc(receipt([updated(20)]));
      },
    });
    const path = '/routes?create=1&model=model-a';
    const { address, editor } = await createEditor(path);
    mode(editor, '稳定优先');
    fireEvent.click(editor.getByRole('link', { name: '打开已有的路由' }));
    await confirmWith('保存');
    await vi.waitFor(() => expect(server.requests('GET /api/trpc/routes.list')).toHaveLength(2));
    serve(routes);
    await act(async () => {
      persistAuthSession(undefined, 'another-session');
      reading.resolve([...routes, route({ id: 20, modelPattern: 'model-a' })]);
    });
    await screen.findByRole('dialog', { name: '新建路由' });
    expect(address()).toBe(path);
    expect(screen.queryByText(/路由已创建/)).toBeNull();
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it.each([
    [reply(422, { message: '创建路由失败' }), '创建路由失败'],
    [reply(409, { message: '服务器拒绝创建' }), '服务器拒绝创建'],
    [rpc({ id: 20 }), '服务器未返回已保存的资源 ID'],
    ...[0, '20', Number.MAX_SAFE_INTEGER + 1].map(id => [
      rpc({ ...receipt([updated(20)]), result: { ...receipt([updated(20)]).result, items: [{ ...updated(20), id }] } }),
      '服务器未返回已保存的资源 ID',
    ] as const),
  ] as const)('创建回执 %j 无效时留在新建面板并保留草稿', async (response, reason) => {
    serve([], { models: [marketplaceModel('model-a')] });
    server.on({ 'POST /api/trpc/routes.create': response });
    const path = '/routes?create=1&model=model-a';
    const { address, editor } = await createEditor(path);
    mode(editor, '稳定优先');
    fireEvent.click(editor.getByRole('switch', { name: /^创建后立即启用/ }));
    await create();
    expect((await editor.findByRole('alert')).textContent).toContain(reason);
    expect(address()).toBe(path);
    expect(editor.getByRole('tab', { name: '稳定优先', selected: true })).toBeTruthy();
    expect(editor.getByRole('switch', { name: /^创建后立即启用/, checked: false })).toBeTruthy();
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).toMatchObject({ enabled: false });
    expect(editor.getByRole('button', { name: '创建路由' })).toHaveProperty('disabled', false);
    expect(screen.queryByText('路由已创建')).toBeNull();
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('创建成功后刷新失败会退出新建，重试刷新不会再次提交', async () => {
    const routes: ManagedRoute[] = [];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.create': ({ body }: { body: { enabled: boolean } }) => {
        routes.push(route({ id: 20, modelPattern: 'model-a', enabled: body.enabled }));
        server.on({ 'GET /api/trpc/routes.list': reply(500, { message: '数据库正忙' }) });
        return rpc(receipt([updated(20)]));
      },
    });
    const { address } = await renderEditor('/routes?create=1&model=model-a');
    fireEvent.click(await screen.findByRole('switch', { name: /^创建后立即启用/ }));
    await create();
    expect(await screen.findByText('路由已创建，列表刷新失败，请刷新后再调整通道')).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '新建路由' })).toBeNull());
    expect(address()).toBe('/routes');
    server.on({ 'GET /api/trpc/routes.list': routes });
    press('重试');
    expect(await list(1)).toEqual(['model-a']);
    expect(isOn('model-a')).toBe(false);
    expect(server.requests('POST /api/trpc/routes.create')[0]!.body).toMatchObject({ enabled: false });
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('没有选模型时不提交，并说明缺什么', async () => {
    serve([]);
    await createEditor();
    await create();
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
    const routes: ManagedRoute[] = [];
    serve(routes);
    acceptCreation(routes, { modelPattern: 're:^model-' });
    server.on({
      'POST /api/trpc/routes.matchModels': ({ body }: { body: string }) =>
        rpc(body === 're:^(' ? { matches: [], error: '无效的正则' } : { matches: ['model-a'] }),
    });
    const { editor } = await createEditor();
    mode(editor, '正则');
    await create();
    expect((await editor.findByRole('alert')).textContent).toBe('请选择模型，或填写匹配规则');
    const pattern = editor.getByRole('textbox', { name: '正则表达式' });
    expect(document.activeElement).toBe(pattern);
    fireEvent.change(pattern, { target: { value: '^(' } });
    await editor.findByText('无效的正则');
    const message = editor.getByRole('alert');
    expect(message.textContent).toBe('无效的正则');
    expect(pattern.getAttribute('aria-invalid')).toBe('true');
    expect(pattern.getAttribute('aria-describedby')).toBe(message.id);
    await create();
    expect(changes()).toEqual([]);
    fireEvent.change(pattern, { target: { value: '^model-' } });
    await editor.findByText(/匹配到 1 个模型/);
    expect(pattern.getAttribute('aria-invalid')).toBeNull();
    await create();
    await waitFor(() => expect(changes()).toEqual(['POST /api/trpc/routes.create']));
  });

  it('合并路由缺少名称或来源时，焦点移到缺的那一项', async () => {
    serve([route({ id: 1, modelPattern: 'model-a' })]);
    const { editor } = await createEditor();
    mode(editor, '合并路由');
    await create();
    const name = editor.getByRole('textbox', { name: '对外模型名' });
    expect((await editor.findByRole('alert')).textContent).toBe('请填写对外模型名');
    expect(document.activeElement).toBe(name);
    fireEvent.change(name, { target: { value: 'fast' } });
    expect(editor.queryByRole('alert')).toBeNull();
    await create();
    expect((await editor.findByRole('alert')).textContent).toBe('请至少勾选一条要合并的路由');
    expect(document.activeElement).toBe(editor.getByRole('checkbox', { name: /model-a/ }));
    expect(changes()).toEqual([]);
  });

  it.each([
    ['通配符', 'model-*', 'model-*'],
    ['正则', '^model-', 're:^model-'],
  ])('%s：显示匹配到几个模型，创建后进入已保存的路由', async (name, text, pattern) => {
    const routes: ManagedRoute[] = [];
    serve(routes);
    acceptCreation(routes, {
      modelPattern: pattern,
      channels: channels(20, { id: 8, sourceModel: 'model-a' }, { id: 9, sourceModel: 'model-b' }),
    });
    server.on({
      'POST /api/trpc/routes.matchModels': ({ body }: { body: string }) => rpc({
        matches: body === pattern ? ['model-a', 'model-b'] : [],
      }),
    });
    const { editor } = await createEditor();
    mode(editor, name);
    fireEvent.change(await editor.findByRole('textbox', { name: name === '正则' ? '正则表达式' : '通配符' }), { target: { value: text } });
    expect(await editor.findByText(/匹配到 2 个模型/)).toBeTruthy();
    expect(editor.queryByRole('group', { name: '通道' })).toBeNull();
    await create();
    const saved = within(await screen.findByRole('dialog', { name: pattern }));
    expect(saved.getByRole('switch', { name: '启用通道 user-8 model-a' })).toBeTruthy();
    expect(saved.getByRole('switch', { name: '启用通道 user-9 model-b' })).toBeTruthy();
    expect(await screen.findByText('路由已创建')).toBeTruthy();
    expect(server.requests('POST /api/trpc/routes.create')[0]?.body).toMatchObject({ modelPattern: pattern, enabled: true });
    expect(server.requests('POST /api/trpc/routes.create')[0]?.body).not.toHaveProperty('channels');
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });

  it('合并路由：勾选来源，用自己的名称对外', async () => {
    const routes = [route({ id: 1, modelPattern: 'model-a' }), route({ id: 2, modelPattern: 'model-b' }), route({ id: 3, modelPattern: 'model-*' })];
    serve(routes);
    acceptCreation(routes, { modelPattern: 'fast', displayName: 'fast', routeMode: 'explicit_group', sourceRouteIds: [2], channels: routes[1]!.channels });
    const { editor } = await createEditor();
    mode(editor, '合并路由');
    const names = editor.getAllByRole('checkbox');
    // 匹配规则不能作为来源。
    expect(names).toHaveLength(2);
    fireEvent.click(editor.getByRole('checkbox', { name: /model-b/ }));
    fireEvent.change(editor.getByRole('textbox', { name: '对外模型名' }), { target: { value: 'fast' } });
    await create();
    const saved = within(await screen.findByRole('dialog', { name: 'fast' }));
    expect(saved.queryByRole('combobox', { name: '添加通道' })).toBeNull();
    expect(server.requests('POST /api/trpc/routes.create')[0]?.body).toMatchObject({ routeMode: 'explicit_group', displayName: 'fast', sourceRouteIds: [2], enabled: true });
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
    expect(changes()).toEqual(['POST /api/trpc/routes.create']);
  });
});

describe('编辑路由', () => {
  const three = (value: Partial<ManagedRoute> = {}) =>
    route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2 }, { id: 3, priority: 1 }), ...value });
  const routeChanged = rpc({ ...receipt([{ id: 7, write: 'failed', reason: 'routeChanged', sync: 'notRequired' }]), updatedAt: null });

  it.each(['weighted', 'stable_first'] as const)('%s 按优先级分档显示，方向键和菜单都能换档并保存', async (routingStrategy) => {
    serve([three({ routingStrategy })]);
    server.on({ 'POST /api/trpc/routes.update': routeSaved, 'POST /api/trpc/routes.updateChannels': savedChannels });
    await openEditor('/routes?edit=7');
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    const item = (name: string) => screen.getByRole('listitem', { name: new RegExp(`^${name}，`) });
    fireEvent.keyDown(item('user-3'), { key: 'ArrowUp' });
    expect(shownTiers()).toEqual([['user-1', 'user-3', 'user-2']]);
    fireEvent.keyDown(item('user-3'), { key: 'ArrowDown', shiftKey: true });
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    fireEvent.click(screen.getByRole('button', { name: '更多操作 user-2' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /P2/ }));
    expect(shownTiers()).toEqual([['user-1'], ['user-3'], ['user-2']]);
    save();
    await waitFor(() =>
      expect(server.requests('POST /api/trpc/routes.updateChannels')[0]?.body).toMatchObject({ updates: [{ id: 2, priority: 2, sortOrder: 0 }] }),
    );
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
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
    fireEvent.click(screen.getByRole('button', { name: '更多操作 user-3' }));
    fireEvent.click(await screen.findByRole('menuitemradio', { name: /P1/ }));
    expect(screen.getByText('user-3 已移到 P1 第 1 条')).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: '更多操作 user-3' })));
    expect(within(item('user-3')).getByRole('button', { expanded: true, name: /^user-3/ })).toBeTruthy();
  });

  it('拖动时按 Esc 只取消拖动，不关闭抽屉', async () => {
    serve([three()]);
    await openEditor('/routes?edit=7');
    fireEvent.pointerDown(screen.getByRole('listitem', { name: /^user-1，/ }), { button: 0, pointerId: 1, clientX: 10, clientY: 10 });
    fireEvent.pointerMove(window, { pointerId: 1, clientX: 10, clientY: 40 });
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    expect(screen.getByRole('dialog', { name: 'model-a' })).toBeTruthy();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(shownTiers()).toEqual([['user-1', 'user-2'], ['user-3']]);
    // 没有在拖动时，Esc 仍然关闭抽屉。
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'model-a' })).toBeNull());
  });

  it('同一档里换了顺序时，按新的顺序保存', async () => {
    serve([three()]);
    server.on({ 'POST /api/trpc/routes.update': routeSaved, 'POST /api/trpc/routes.updateChannels': savedChannels });
    await openEditor('/routes?edit=7');
    fireEvent.keyDown(screen.getByRole('listitem', { name: /^user-1，/ }), { key: 'ArrowDown' });
    save();
    await waitFor(() =>
      expect(server.requests('POST /api/trpc/routes.updateChannels')[0]?.body).toMatchObject({ updates: [{ id: 1, priority: 0, sortOrder: 1 }] }),
    );
  });

  it('只提交改过的通道，其余通道继续自动维护', async () => {
    const routes = [three()];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.update': () => {
        routes[0]!.channels.push(channel({ id: 4, routeId: 7 }));
        return routeSaved({ body: { id: 7 } });
      },
      'POST /api/trpc/routes.updateChannels': savedChannels,
    });
    await openEditor('/routes?edit=7');
    const weight = screen.getByRole('spinbutton', { name: 'user-2 权重' });
    fireEvent.change(weight, { target: { value: '30' } });
    // 回车只表示填好了，不提交表单。
    expect(fireEvent.keyDown(weight, { key: 'Enter' })).toBe(false);
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
    expect(server.requests('POST /api/trpc/routes.updateChannels')[0]!.body).toMatchObject({ updates: [{ id: 2, weight: 30 }] });
  });

  it('只改路由本身时不动通道', async () => {
    serve([three()]);
    server.on({ 'POST /api/trpc/routes.update': routeSaved });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('tab', { name: '成本优先' }));
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update']);
    expect(server.requests('POST /api/trpc/routes.update')[0]!.body).toMatchObject({ routingPreset: 'cost' });
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
  });

  it('路由更新返回失败时保留通道草稿，不继续同步通道', async () => {
    serve([three()]);
    server.on({ 'POST /api/trpc/routes.update': routeChanged });
    const { editor } = await openEditor('/routes?edit=7');
    fireEvent.change(editor.getByRole('spinbutton', { name: 'user-2 权重' }), { target: { value: '30' } });
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('路由已变更');
    expect(editor.getByRole('spinbutton', { name: 'user-2 权重' })).toHaveProperty('value', '30');
    expect(changes()).toEqual(['POST /api/trpc/routes.update']);
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
  });

  const updateRoute = 'POST /api/trpc/routes.update';
  const updateChannels = 'POST /api/trpc/routes.updateChannels';
  const confirmed = '2026-01-02T00:00:00.000Z';
  const newer = '2026-01-03T00:00:00.000Z';
  const unchanged = ({ body }: { body: { id: number; expectedUpdatedAt: string | null } }) =>
    rpc({ ...receipt([{ id: body.id, write: 'unchanged', sync: 'notRequired' }]), updatedAt: body.expectedUpdatedAt });

  // 改权重需要两条同档通道。排除站点会移走第一条，此时要再多准备一条。
  const renameRoute = (exclude = false) => route({
    id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2 }, ...(exclude ? [{ id: 3 }] : [])),
  });

  async function renameAndChangeWeight() {
    const { editor } = await openEditor('/routes?edit=7');
    fireEvent.click(editor.getByRole('button', { name: '高级设置', expanded: false }));
    const name = await editor.findByRole('textbox', { name: '对外模型名' });
    const weight = () => editor.getByRole('spinbutton', { name: 'user-2 权重' });
    fireEvent.change(name, { target: { value: 'A' } });
    fireEvent.change(weight(), { target: { value: '30' } });
    await act(async () => { fireEvent.click(editor.getByRole('button', { name: '保存更改' })); });
    return { editor, name, weight };
  }

  async function failChannelsAfterRename({ concurrent, syncFailed, exclude }: {
    concurrent?: boolean; syncFailed?: boolean; exclude?: boolean;
  } = {}) {
    const item = renameRoute(exclude);
    serve([item]);
    server.on({
      [updateRoute]: ({ body }: { body: { displayName: string; expectedUpdatedAt: string } }) => {
        if (body.expectedUpdatedAt !== item.updatedAt) return routeChanged;
        item.updatedAt = item.displayName ? '2026-01-04T00:00:00.000Z' : confirmed;
        item.displayName = body.displayName;
        if (syncFailed) {
          const failed = { id: 7, write: 'updated', sync: 'failed', syncReason: 'channelSyncFailed' } as const;
          return rpc({ ...receipt([failed], [20]), updatedAt: item.updatedAt });
        }
        return rpc({ ...receipt([updated(7)]), updatedAt: item.updatedAt });
      },
      [updateChannels]: () => {
        if (concurrent) {
          item.displayName = 'B';
          item.updatedAt = newer;
        }
        return reply(409, { message: '通道写入失败' });
      },
    });
    const { editor, name, weight } = await renameAndChangeWeight();
    expect((await editor.findByRole('alert')).textContent).toContain('已保存部分配置');
    await screen.findByRole('dialog', { name: concurrent ? 'B' : 'A' });
    server.on({ [updateChannels]: savedChannels });
    return { item, editor, name, weight };
  }

  it.each([false, true])('部分保存后他人已改名，直接重试也要核对版本（已撤回通道变更 %s）', async (undoChannel) => {
    const { editor, name, weight } = await failChannelsAfterRename({ concurrent: true });
    if (undoChannel) fireEvent.change(weight(), { target: { value: '10' } });
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('路由已变更');
    expect(name).toHaveProperty('value', 'A');
    expect(weight()).toHaveProperty('value', undoChannel ? '10' : '30');
    expect(screen.queryByText('路由已保存')).toBeNull();
    expect(changes()).toEqual([updateRoute, updateChannels]);
  });

  it('重试时路由已删除，列表刷新仍保留打开的草稿', async () => {
    const { editor } = await failChannelsAfterRename();
    server.on({ 'GET /api/trpc/routes.list': rpc([]) });
    await act(async () => { save(); });
    expect((await editor.findByRole('alert')).textContent).toContain('路由不存在');
    await screen.findByText('还没有路由');
    const draft = within(screen.getByRole('dialog'));
    expect(draft.getByRole('textbox', { name: '对外模型名' })).toHaveProperty('value', 'A');
    const weights = draft.getAllByRole<HTMLInputElement>('spinbutton', { name: / 权重$/ });
    expect(weights.map((input) => input.value)).toEqual(['10', '30']);
    expect(changes()).toEqual([updateRoute, updateChannels]);
  });

  it('列表上次刷新后路由版本又变了，即使名称相同也不继续写入通道', async () => {
    const { item, editor } = await failChannelsAfterRename();
    item.updatedAt = newer;
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('路由已变更');
    expect(changes()).toEqual([updateRoute, updateChannels]);
  });

  it('重试时版本未变，只续存通道', async () => {
    await failChannelsAfterRename();
    save();
    await screen.findByText('路由已保存');
    expect(changes()).toEqual([updateRoute, updateChannels, updateChannels]);
  });

  it('核对路由版本期间切换会话，迟到的回读不能触发通道写入或成功提示', async () => {
    const { item } = await failChannelsAfterRename();
    const list = 'GET /api/trpc/routes.list';
    const reading = deferred<ManagedRoute[]>();
    const before = server.requests(list).length;
    server.on({ [list]: async () => rpc(await reading.promise) });
    save();
    await waitFor(() => expect(server.requests(list)).toHaveLength(before + 1));
    serve([three({ displayName: '新会话' })]);
    await act(async () => {
      persistAuthSession(undefined, 'another-session');
      reading.resolve([item]);
    });
    await screen.findByRole('dialog', { name: '新会话' });
    expect(changes()).toEqual([updateRoute, updateChannels]);
    expect(screen.queryByText('路由已保存')).toBeNull();
  });

  it('丢失后续回执时，核对到新配置也要保留之前的待同步目标', async () => {
    const { item, editor, name } = await failChannelsAfterRename({ syncFailed: true });
    server.on({
      [updateRoute]: () => {
        item.displayName = 'C';
        item.updatedAt = newer;
        return reply(504, { message: '请求超时' });
      },
    });
    fireEvent.change(name, { target: { value: 'C' } });
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('请求超时');
    await screen.findByRole('dialog', { name: 'C' });
    save();
    await screen.findByText('路由配置已核对，未收到上次的通道同步结果，请检查通道');
    const retry = await screen.findByRole('button', { name: '重试同步' });
    expect(retry.closest('[role=alert]')?.textContent).toContain('#20');
    expect(changes()).toEqual([updateRoute, updateChannels, updateRoute, updateChannels]);
  });

  it.each([
    { committed: true, next: 'A' }, { committed: true, next: 'C' },
    { committed: false, next: 'A' }, { committed: false, next: 'C' },
  ])('改名为 A 超时，再保存 $next 前核对原提交（已落库 $committed）', async ({ committed, next }) => {
    const item = renameRoute();
    const original = item.updatedAt;
    serve([item]);
    server.on({
      [updateRoute]: ({ body }: { body: { displayName: string; expectedUpdatedAt: string } }) => {
        if (body.expectedUpdatedAt !== item.updatedAt) return routeChanged;
        if (server.requests(updateRoute).length === 1) {
          if (committed) {
            item.displayName = body.displayName;
            item.updatedAt = confirmed;
          }
          throw Object.assign(new Error('请求超时'), { name: 'TimeoutError' });
        }
        item.displayName = body.displayName;
        item.updatedAt = newer;
        return rpc({ ...receipt([updated(item.id)]), updatedAt: newer });
      },
      [updateChannels]: savedChannels,
    });
    const { editor, name } = await renameAndChangeWeight();
    expect((await editor.findByRole('alert')).textContent).toContain('请求超时');
    if (committed) await screen.findByRole('dialog', { name: 'A' });
    expect(name).toHaveProperty('value', 'A');
    expect(changes()).toEqual([updateRoute]);
    if (next !== 'A') fireEvent.change(name, { target: { value: next } });
    save();
    await waitFor(() => expect(changes().at(-1)).toBe(updateChannels));
    const skip = committed && next === 'A';
    expect(changes()).toEqual(skip ? [updateRoute, updateChannels] : [updateRoute, updateRoute, updateChannels]);
    if (!skip) expect(server.requests(updateRoute)[1]?.body).toMatchObject({ displayName: next, expectedUpdatedAt: committed ? confirmed : original });
    expect(server.requests(updateChannels)[0]?.body).toMatchObject({ updates: [{ id: 2, weight: 30 }] });
    expect(item.displayName).toBe(next);
    await screen.findByText(committed ? '路由配置已核对，未收到上次的通道同步结果，请检查通道' : '路由已保存');
  });

  it('部分保存后下一次改名未落库，核对到已保存的名称和版本才能提交最新草稿', async () => {
    const { editor, item, name, weight } = await failChannelsAfterRename({ syncFailed: true });
    server.on({ [updateRoute]: reply(504, { message: '请求超时' }) });
    fireEvent.change(name, { target: { value: 'C' } });
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('请求超时');
    expect(name).toHaveProperty('value', 'C');
    expect(weight()).toHaveProperty('value', '30');
    expect(changes()).toEqual([updateRoute, updateChannels, updateRoute]);
    fireEvent.change(name, { target: { value: 'D' } });
    server.on({
      [updateRoute]: ({ body }: { body: { displayName: string; expectedUpdatedAt: string } }) => {
        if (body.expectedUpdatedAt !== item.updatedAt) return routeChanged;
        item.displayName = body.displayName;
        item.updatedAt = newer;
        return rpc({ ...receipt([updated(item.id)]), updatedAt: newer });
      },
    });
    save();
    await screen.findByText('路由已保存');
    expect(item.displayName).toBe('D');
    expect(server.requests(updateRoute).map(request => request.body)).toMatchObject([
      { displayName: 'A', expectedUpdatedAt: three().updatedAt },
      { displayName: 'C', expectedUpdatedAt: confirmed },
      { displayName: 'D', expectedUpdatedAt: confirmed },
    ]);
    expect(changes()).toEqual([updateRoute, updateChannels, updateRoute, updateRoute, updateChannels]);
    const retry = await screen.findByRole('button', { name: '重试同步' });
    expect(retry.closest('[role=alert]')?.textContent).toContain('#20');
  });

  it('合并路由只换来源顺序，独享来源策略已修正但回执超时，核对新版本后不重复提交', async () => {
    const source = three();
    const group = route({
      id: 8, modelPattern: 'fast', displayName: 'fast', routeMode: 'explicit_group',
      sourceRouteIds: [7, 9], routingStrategy: 'stable_first', channels: source.channels,
    });
    serve([group, source, route({ id: 9, modelPattern: 'model-b', routingStrategy: 'stable_first' })]);
    server.on({
      [updateRoute]: () => {
        source.routingStrategy = 'stable_first';
        source.updatedAt = confirmed;
        group.updatedAt = confirmed;
        return reply(504, { message: '请求超时' });
      },
    });
    const { editor } = await openEditor('/routes?edit=8');
    const first = editor.getByRole('checkbox', { name: /model-a/ });
    fireEvent.click(first);
    fireEvent.click(first);
    save();
    expect((await editor.findByRole('alert')).textContent).toContain('请求超时');
    expect(server.requests(updateRoute)[0]?.body).toMatchObject({ sourceRouteIds: [9, 7], expectedUpdatedAt: three().updatedAt });
    save();
    await screen.findByText('路由配置已核对，未收到上次的通道同步结果，请检查通道');
    expect(changes()).toEqual([updateRoute]);
  });

  it('部分保存后再改名称，沿用已确认的版本并继续保存待提交的权重', async () => {
    const { name, item } = await failChannelsAfterRename();
    fireEvent.change(name, { target: { value: 'C' } });
    save();
    await screen.findByText('路由已保存');
    expect(item.displayName).toBe('C');
    expect(server.requests(updateRoute)[1]?.body).toMatchObject({ displayName: 'C', expectedUpdatedAt: confirmed });
    expect(server.requests(updateChannels)[1]?.body).toMatchObject({ updates: [{ id: 2, weight: 30 }] });
    expect(changes()).toEqual([updateRoute, updateChannels, updateRoute, updateChannels]);
  });

  it('部分保存后他人已改名，继续编辑或改回先前的名称都不能覆盖对方的修改', async () => {
    const { editor, name, weight, item } = await failChannelsAfterRename({ concurrent: true });
    for (const value of ['C', 'A']) {
      fireEvent.change(name, { target: { value } });
      save();
      expect((await editor.findByRole('alert')).textContent).toContain('路由已变更');
      expect(server.requests(updateRoute).at(-1)?.body).toMatchObject({ displayName: value, expectedUpdatedAt: confirmed });
      expect(weight()).toHaveProperty('value', '30');
      expect(item.displayName).toBe('B');
    }
    expect(changes()).toEqual([updateRoute, updateChannels, updateRoute, updateRoute]);
  });

  it.each([false, true])('恢复草稿并采纳新基线后，改回先前的名称仍提交（排除站点模型 %s）', async (exclude) => {
    const { item, name, weight } = await failChannelsAfterRename({ concurrent: true, exclude });
    if (exclude) {
      server.on({
        'GET /api/trpc/sites.disabledModels': { siteId: 1, models: [] },
        'POST /api/trpc/sites.replaceDisabledModels': { siteId: 1, models: ['model-a'] },
        'POST /api/trpc/routes.rebuild': () => {
          item.channels = item.channels.slice(1);
          return rebuilt;
        },
      });
      await disableModelOnSite();
      await screen.findByText('模型已在这个站点禁用');
      expect(server.requests('GET /api/trpc/sites.disabledModels').map(({ query }) => JSON.parse(query.get('input')!))).toEqual([{ id: 1 }]);
      expect(server.requests('POST /api/trpc/sites.replaceDisabledModels').map(({ body }) => body)).toEqual([
        { siteId: 1, scope: 'all', models: ['model-a'] },
      ]);
    }
    fireEvent.change(name, { target: { value: '' } });
    fireEvent.change(weight(), { target: { value: '10' } });
    await waitFor(() => expect(name).toHaveProperty('value', 'B'));
    fireEvent.change(name, { target: { value: 'A' } });
    save();
    await screen.findByText('路由已保存');
    expect(item.displayName).toBe('A');
    expect(server.requests(updateRoute).map(({ body }) => body)).toMatchObject([
      { displayName: 'A', expectedUpdatedAt: three().updatedAt },
      { displayName: 'A', expectedUpdatedAt: newer },
    ]);
  });

  it('通道改回原样后再改路由策略，保留服务端新加入的通道', async () => {
    const routes = [three()];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.update': () => {
        routes[0] = three({ channels: [...three().channels, channel({ id: 4, routeId: 7 })] });
        return routeSaved({ body: { id: 7 } });
      },
    });
    await openEditor('/routes?edit=7');
    const weight = screen.getByRole('spinbutton', { name: 'user-2 权重' });
    fireEvent.change(weight, { target: { value: '30' } });
    fireEvent.change(weight, { target: { value: '10' } });
    fireEvent.click(screen.getByRole('tab', { name: '稳定优先' }));
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
    expect(changes()).toEqual(['POST /api/trpc/routes.update']);
  });

  it('移除和添加通道后，按草稿中新旧通道的混合顺序保存', async () => {
    const routes = [three()];
    serve(routes, {
      models: [marketplaceModel('model-a', { routeIds: [7], accounts: [marketplaceAccount({ id: 8 }), marketplaceAccount({ id: 9 })] })],
    });
    server.on({
      'POST /api/trpc/routes.update': routeSaved,
      'POST /api/trpc/routes.createChannels': ({ body }: { body: { channels: ManagedRouteChannel[] } }) => {
        const created = body.channels.map(row => {
          const item = channel({ ...row, routeId: 7, id: 40 + routes[0]!.channels.length, manualOverride: true });
          routes[0]!.channels.push(item);
          return [row.id, { id: item.id, tokenId: item.tokenId }];
        });
        return rpc({ ...receipt(body.channels.map(row => updated(row.id))), channels: Object.fromEntries(created) });
      },
      'POST /api/trpc/routes.updateChannels': savedChannels,
      'POST /api/trpc/routes.removeChannel': ({ body }: { body: { id: number } }) => {
        routes[0]!.channels = routes[0]!.channels.filter((item) => item.id !== body.id);
        return rpc(receipt([updated(body.id)]));
      },
    });
    await openEditor('/routes?edit=7');
    await chooseFromMenu('user-3', '移除通道');
    fireEvent.click(screen.getByRole('button', { name: '添加全部 2 个可用的连接' }));
    expect(shownTiers()).toEqual([['user-1', 'user-2', 'user-8', 'user-9']]);
    fireEvent.keyDown(screen.getByRole('listitem', { name: /^user-8，/ }), { key: 'ArrowUp' });
    expect(shownTiers()).toEqual([['user-1', 'user-8', 'user-2', 'user-9']]);
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(server.requests('POST /api/trpc/routes.createChannels').flatMap(item => (item.body as { channels: unknown[] }).channels)).toEqual([
      expect.objectContaining({ accountId: 8, sourceModel: 'model-a' }),
      expect.objectContaining({ accountId: 9, sourceModel: 'model-a' }),
    ]);
    expect(changes()).toContain('POST /api/trpc/routes.removeChannel');
    expect(server.requests('POST /api/trpc/routes.updateChannels')[0]?.body).toMatchObject({
      updates: [{ id: 43, sortOrder: 1 }, { id: 2, sortOrder: 2 }, { id: 44, sortOrder: 3 }],
    });
  });

  it('权重随机：同一档有多条通道时才能填权重', async () => {
    serve([three()]);
    await openEditor('/routes?edit=7');
    expect(screen.getByRole('spinbutton', { name: 'user-1 权重' })).toBeTruthy();
    expect(screen.queryByRole('spinbutton', { name: 'user-3 权重' })).toBeNull();
    expect(screen.getByRole('tab', { name: '成本优先' })).toBeTruthy();
  });

  it('稳定优先按顺位轮转，可拖动分档，各档共用整条路由的占比', async () => {
    serve([three({ routingStrategy: 'stable_first' })]);
    const { editor } = await openEditor('/routes?edit=7');
    expect(editor.getByText('优先使用近期成功率高的站点，健康站点按优先级轮转')).toBeTruthy();
    expect(editor.queryByText(/不看优先级|P0 都不可用时使用/)).toBeNull();
    expect(editor.getByText('拖通道改优先级')).toBeTruthy();
    expect(editor.queryByRole('spinbutton')).toBeNull();
    expect(editor.queryByRole('slider')).toBeNull();
    await vi.waitFor(() => expect(editor.getAllByTitle('分到的请求').map((item) => item.textContent))
      .toEqual(['34%', '33%', '33%']));
    const first = editor.getByRole('listitem', { name: /^user-1，/ });
    fireEvent.pointerDown(first, { button: 0, pointerId: 1, clientX: 60, clientY: 80 });
    fireEvent.pointerMove(window, { pointerId: 1, clientX: 60, clientY: 40 });
    const target = editor.getByText('拖到这里，设为最优先');
    vi.spyOn(target, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 20, 120, 40));
    fireEvent.pointerUp(window, { pointerId: 1, clientX: 60, clientY: 40 });
    expect(shownTiers()).toEqual([['user-1'], ['user-2'], ['user-3']]);
  });

  it('轮询不分档，也不提供优先级菜单和权重控件', async () => {
    serve([three({ routingStrategy: 'round_robin' })]);
    const { editor } = await openEditor('/routes?edit=7');
    expect(screen.getAllByRole('switch', { name: /^启用通道/ })).toHaveLength(3);
    expect(editor.queryByText(/^P\d+$/)).toBeNull();
    expect(screen.queryByRole('spinbutton')).toBeNull();
    expect(screen.getByRole('tab', { name: '成本优先', selected: false })).toBeTruthy();
    expect(shownTiers()).toEqual([]);
    fireEvent.click(editor.getByRole('button', { name: '更多操作 user-2' }));
    await screen.findByRole('menuitem', { name: '移除通道' });
    expect(screen.queryByRole('menuitemradio')).toBeNull();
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
    const first = channel({ routeId: 7, id: 1, tokenId: 1, token: { id: 1, name: '令牌 1', accountId: 1, enabled: true, isDefault: true } });
    serve(
      [three({ channels: [first] })],
      { models: [marketplaceModel('model-a', { routeIds: [7], accounts: [marketplaceAccount({ tokens })] })] },
    );
    server.on({
      'POST /api/trpc/routes.update': routeSaved,
      'POST /api/trpc/routes.updateChannels': ({ body: { updates: [body] } }: { body: { updates: [{ tokenId: number }] } }) => {
        first.tokenId = body.tokenId;
        first.token = { ...first.token!, id: body.tokenId, name: `令牌 ${body.tokenId}`, isDefault: false };
        first.manualOverride = true;
        return rpc(receipt([updated(first.id)]));
      },
    });
    await openEditor('/routes?edit=7');
    openChannel('user-1');
    await chooseOption('使用的令牌', /令牌 2/);
    save();
    await waitFor(() => expect(server.requests('POST /api/trpc/routes.updateChannels')[0]?.body).toMatchObject({ updates: [{ id: 1, tokenId: 2 }] }));
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
  });

  it('换令牌并改规则后旧通道再次出现，保留草稿并在再次保存时按新编号移除', async () => {
    const tokens = [7, 8].map((id) => ({ id, name: `令牌 ${id}`, isDefault: id === 7, enabled: true, available: true }));
    const item = three({
      modelPattern: 'model-?',
      channels: tokens.map((token, index) => channel({
        routeId: 7, id: index + 1, accountId: 1, sourceModel: 'model-a', tokenId: token.id, token: { id: token.id, isDefault: token.isDefault, name: token.name, enabled: token.enabled, accountId: 1 },
      })),
    });
    serve([item], { models: [marketplaceModel('model-a', { routeIds: [7], accounts: [marketplaceAccount({ tokens })] })] });
    server.on({
      'POST /api/trpc/routes.matchModels': rpc({ matches: ['model-a'] }),
      'POST /api/trpc/routes.update': ({ body }: { body: { modelPattern: string } }) => {
        if (body.modelPattern !== item.modelPattern) {
          item.modelPattern = body.modelPattern;
          item.updatedAt = confirmed;
          item.channels = item.channels.map((entry) => ({ ...entry, id: entry.id + 10 }));
        }
        return routeSaved({ body: { id: item.id } });
      },
      'POST /api/trpc/routes.removeChannel': ({ body }: { body: { id: number } }) => {
        const deleted = item.channels.find((entry) => entry.id === body.id);
        item.channels = item.channels.filter((entry) => entry !== deleted);
        // 首次删除成功后，另一次自动匹配又加入了旧令牌。
        if (deleted?.id === 11) item.channels.push({ ...deleted, id: 21 });
        return rpc(receipt([updated(body.id)]));
      },
    });
    const { editor, address } = await openEditor('/routes?edit=7');
    await chooseFromMenu('user-1 令牌 8 model-a', '移除通道');
    openChannel('user-1');
    await chooseOption('使用的令牌', /令牌 8/);
    fireEvent.change(editor.getByRole('textbox', { name: '通配符' }), { target: { value: 'model-*' } });
    save();
    expect((await editor.findByRole('alert')).textContent).toMatch(/已保存部分配置.*核对.*保留草稿/);
    expect(screen.queryByText('路由已保存')).toBeNull();
    expect(address()).toBe('/routes?edit=7');
    expect(editor.getByRole('textbox', { name: '通配符' })).toHaveProperty('value', 'model-*');
    expect(editor.getAllByRole('switch', { name: /^启用通道/ })).toHaveLength(1);
    expect(editor.getByRole('switch', { name: '启用通道 user-1 令牌 8 model-a' })).toBeTruthy();
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(item.channels.map(({ tokenId }) => tokenId)).toEqual([8]);
    expect(changes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.removeChannel']);
  });

  async function disableModelOnSite() {
    openChannel('user-1');
    press('在这个站点禁用此模型');
    fireEvent.click(await screen.findByRole('button', { name: '禁用模型' }));
  }

  it('在站点禁用模型时保留原来的名单，回读不覆盖新编辑，改回原样后跟随重建结果刷新', async () => {
    const reading = deferred<ManagedRoute[]>();
    serve([three({ channels: channels(7, { id: 1 }, { id: 2 }, { id: 3 }) })]);
    server.on({
      'GET /api/trpc/sites.disabledModels': { siteId: 1, models: ['model-old'] },
      'POST /api/trpc/sites.replaceDisabledModels': { siteId: 1, models: ['model-old', 'model-a'] },
      'POST /api/trpc/routes.rebuild': rebuilt,
    });
    const { editor } = await openEditor('/routes?edit=7');
    server.on({ 'GET /api/trpc/routes.list': async () => rpc(await reading.promise) });
    await disableModelOnSite();
    expect(await screen.findByText('模型已在这个站点禁用')).toBeTruthy();
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[0]!.body).toEqual({ siteId: 1, scope: 'all', models: ['model-old', 'model-a'] });
    expect(server.requests('POST /api/trpc/routes.rebuild')[0]!.body).toEqual({});
    const weight = () => editor.getByRole('spinbutton', { name: 'user-2 权重' });
    fireEvent.change(weight(), { target: { value: '30' } });
    await act(async () => {
      reading.resolve([three({ channels: channels(7, { id: 2 }, { id: 3 }, { id: 4 }) })]);
    });
    expect(weight()).toHaveProperty('value', '30');
    fireEvent.change(weight(), { target: { value: '10' } });
    await waitFor(() => {
      expect(shownTiers()).toEqual([['user-2', 'user-3', 'user-4']]);
      expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    });
    expect(changes()).toEqual(['POST /api/trpc/sites.replaceDisabledModels', 'POST /api/trpc/routes.rebuild']);
  });

  it.each([
    ['不补回已移除的自动通道', false],
    ['移除重建时保留的手动通道', true],
  ] as const)('在站点禁用模型尚未完成时保存，保留其他站点的新权重，%s', async (_, manualOverride) => {
    const item = three({ channels: channels(7, { id: 1, manualOverride }, { id: 2 }, { id: 3 }) });
    const rebuild = deferred<typeof rebuilt>();
    serve([item]);
    server.on({
      'GET /api/trpc/sites.disabledModels': { siteId: 1, models: [] },
      'POST /api/trpc/sites.replaceDisabledModels': { siteId: 1, models: ['model-a'] },
      'POST /api/trpc/routes.rebuild': () => rebuild.promise,
      'POST /api/trpc/routes.update': routeSaved,
      'POST /api/trpc/routes.updateChannels': savedChannels,
      'POST /api/trpc/routes.removeChannel': ({ body }: { body: { id: number } }) => {
        item.channels = item.channels.filter((entry) => entry.id !== body.id);
        return rpc(receipt([updated(body.id)]));
      },
    });
    await openEditor('/routes?edit=7');
    fireEvent.change(screen.getByRole('spinbutton', { name: 'user-2 权重' }), { target: { value: '30' } });
    await disableModelOnSite();
    await vi.waitFor(() => expect(server.requests('POST /api/trpc/routes.rebuild')).toHaveLength(1));
    save();
    expect(server.requests('POST /api/trpc/routes.update')).toHaveLength(0);
    if (!manualOverride) item.channels = item.channels.slice(1);
    rebuild.resolve(rebuilt);
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual([
      'POST /api/trpc/sites.replaceDisabledModels', 'POST /api/trpc/routes.rebuild', 'POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels',
      ...(manualOverride ? ['POST /api/trpc/routes.removeChannel'] : []),
    ]);
    expect(server.requests('POST /api/trpc/routes.updateChannels')[0]!.body).toMatchObject({ updates: [{ id: 2, weight: 30 }] });
    expect(item.channels.map(({ id }) => id)).toEqual([2, 3]);
  });

  it('禁用模型后只需保存重建保留的手动通道，删除失败可重试', async () => {
    const sameSite = channel().site;
    const item = three({
      channels: channels(7,
        { id: 1, manualOverride: true }, { id: 2 },
        { id: 3, site: sameSite, sourceModel: 'model-b' }, { id: 4, site: sameSite },
      ),
    });
    serve([item]);
    server.on({
      'GET /api/trpc/sites.disabledModels': { siteId: 1, models: [] },
      'POST /api/trpc/sites.replaceDisabledModels': { siteId: 1, models: ['model-a'] },
      'POST /api/trpc/routes.rebuild': () => {
        item.channels = item.channels.filter(({ id }) => id !== 4);
        return rebuilt;
      },
      'POST /api/trpc/routes.update': unchanged,
      'POST /api/trpc/routes.removeChannel': reply(409, { message: '通道仍在使用' }),
    });
    const { editor } = await openEditor('/routes?edit=7');
    openChannel('user-1');
    press('在这个站点禁用此模型');
    expect(await screen.findByText(/所有连接都会立即停止自动匹配.*保存当前路由才能移除.*手动通道/)).toBeTruthy();
    fireEvent.click(await screen.findByRole('button', { name: '禁用模型' }));
    expect(await screen.findByText('模型已在这个站点禁用')).toBeTruthy();
    expect(shownTiers()).toEqual([['user-2', 'user-3 model-b']]);
    expect(changes()).toEqual(['POST /api/trpc/sites.replaceDisabledModels', 'POST /api/trpc/routes.rebuild']);
    save();
    expect((await editor.findByRole('alert')).textContent).toMatch(/通道仍在使用.*保留草稿/);
    expect(screen.queryByText('路由已保存')).toBeNull();
    expect(shownTiers()).toEqual([['user-2', 'user-3 model-b']]);
    server.on({
      'POST /api/trpc/routes.removeChannel': ({ body }: { body: { id: number } }) => {
        item.channels = item.channels.filter((entry) => entry.id !== body.id);
        return rpc(receipt([updated(body.id)]));
      },
    });
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(changes()).toEqual([
      'POST /api/trpc/sites.replaceDisabledModels', 'POST /api/trpc/routes.rebuild',
      'POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.removeChannel',
    ]);
    expect(item.channels.map(({ id }) => id)).toEqual([2, 3]);
  });

  it('可以换图标', async () => {
    serve([three()]);
    server.on({ 'POST /api/trpc/routes.update': routeSaved });
    await openEditor('/routes?edit=7');
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    const icon = await screen.findByRole('combobox', { name: '图标' });
    fireEvent.keyDown(icon, { key: 'ArrowDown' });
    fireEvent.change(icon, { target: { value: '不显示' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    fireEvent.keyDown(icon, { key: 'Enter' });
    save();
    await waitFor(() => expect(server.requests('POST /api/trpc/routes.update')[0]?.body).toMatchObject({ displayIcon: '__route_icon_none__' }));
  });

  it('合并路由的通道只能看，要改去来源路由', async () => {
    serve([three(), route({ id: 8, modelPattern: 'fast', displayName: 'fast', routeMode: 'explicit_group', sourceRouteIds: [7], channels: three().channels })]);
    await openEditor('/routes?edit=8');
    expect(screen.getAllByRole('listitem', { name: /^user-\d，P/ })).toHaveLength(3);
    expect(screen.queryByRole('switch', { name: /^启用通道/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /^更多操作 user-/ })).toBeNull();
    openChannel('user-1');
    expect(screen.getByText('编辑来源路由').closest('a')?.getAttribute('href')).toBe('/routes?edit=7');
  });

  it('保存失败时保留填写的内容，再次保存不会重复新建', async () => {
    serve([three()]);
    server.on({ 'POST /api/trpc/routes.update': unchanged, 'POST /api/trpc/routes.updateChannels': reply(400, { message: '该令牌不支持当前模型' }) });
    await openEditor('/routes?edit=7');
    fireEvent.change(screen.getByRole('spinbutton', { name: 'user-1 权重' }), { target: { value: '50' } });
    save();
    expect((await screen.findByRole('alert')).textContent).toContain('该令牌不支持当前模型');
    expect(screen.getByRole('spinbutton', { name: 'user-1 权重' })).toHaveProperty('value', '50');
    server.on({ 'POST /api/trpc/routes.updateChannels': savedChannels });
    save();
    expect(await screen.findByText('路由已保存')).toBeTruthy();
    expect(server.requests('POST /api/trpc/routes.create')).toHaveLength(0);
  });

  it.each([
    ['正则', '正则表达式', '^draft-'],
    ['通配符', '通配符', 'draft-*'],
  ])('切回指定模型再启用连接，刷新模型但保留之前的%s输入', async (mode, label, text) => {
    const [first, ...others] = three().channels;
    const routes = [three({ channels: [{ ...first!, account: { ...first!.account, status: 'disabled' } }, ...others] })];
    serve(routes);
    server.on({
      'POST /api/trpc/routes.matchModels': rpc({ matches: ['model-a'] }),
      'POST /api/trpc/accounts.batch': () => {
        routes[0] = three({ modelPattern: 'model-b' });
        return accountBatch([1]);
      },
    });
    const { editor } = await openEditor('/routes?edit=7');
    press('高级设置');
    const switchTo = (name: string) => fireEvent.click(editor.getByRole('tab', { name }));
    switchTo(mode);
    fireEvent.change(editor.getByRole('textbox', { name: label }), { target: { value: text } });
    switchTo('指定模型');
    expect(editor.getByPlaceholderText('model-a')).toBeTruthy();
    press('启用连接');
    await editor.findByPlaceholderText('model-b');
    switchTo(mode);
    expect(editor.getByRole('textbox', { name: label })).toHaveProperty('value', text);
    expect(changes()).toEqual(['POST /api/trpc/accounts.batch']);
    expect(server.requests('POST /api/trpc/accounts.batch')[0]?.body).toEqual({ ids: [1], action: 'enable' });
  });

  it('在编辑器里启用连接马上生效，没有启用时把原因写在这条通道', async () => {
    const [first, ...others] = three().channels;
    serve([three({ channels: [{ ...first!, account: { ...first!.account, status: 'disabled' } }, ...others] })]);
    server.on({
      'GET /api/accounts': { accounts: [account({ id: 1, displayName: '主力' })] },
      'POST /api/trpc/accounts.batch': reply(500, { message: '数据库正忙' }),
    });
    await openEditor('/routes?edit=7');
    const item = () => within(screen.getByRole('listitem', { name: /^主力，/ }));
    fireEvent.click(item().getByRole('button', { name: '启用连接' }));
    expect(item().queryByRole('button', { name: '启用连接' })).toBeNull();
    expect((await item().findByRole('alert')).textContent).toContain('没有启用：数据库正忙');
    expect(item().getByRole('button', { name: '启用连接' })).toBeTruthy();
    server.on({ 'POST /api/trpc/accounts.batch': accountBatch([1]) });
    fireEvent.click(item().getByRole('button', { name: '重试' }));
    await waitFor(() => expect(server.requests('POST /api/trpc/accounts.batch')).toHaveLength(2));
    expect(item().queryByRole('alert')).toBeNull();
    // 连接当场启用，和这条路由要不要保存没有关系。
    expect(changes()).toEqual(['POST /api/trpc/accounts.batch', 'POST /api/trpc/accounts.batch']);
    expect(server.requests('POST /api/trpc/accounts.batch').map(({ body }) => body)).toEqual([
      { ids: [1], action: 'enable' }, { ids: [1], action: 'enable' },
    ]);
  });

  it('路由已经不存在时关闭编辑器并清理地址', async () => {
    serve([three()]);
    const { address } = renderPage(<RoutesPage />, { path: '/routes?edit=99' });
    await list(1);
    await waitFor(() => expect(address()).toBe('/routes'));
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('占比', () => {
  const two = (value: Partial<ManagedRoute> = {}) =>
    route({ id: 7, modelPattern: 'model-a', channels: channels(7, { id: 1 }, { id: 2, weight: 30 }), ...value });
  const previews = () => server.requests('POST /api/trpc/routes.preview').map(({ body }) => body as RouteDraftPreview);
  const shares = () => screen.getAllByRole<HTMLInputElement>('spinbutton', { name: / 占比$/ }).map((input) => input.value);
  const weigh = (name: string, value: string) =>
    fireEvent.change(screen.getByRole('spinbutton', { name: `${name} 权重` }), { target: { value } });

  it('打开就写着每条通道分到多少，改了权重自动重新计算', async () => {
    serve([two()]);
    await openEditor('/routes?edit=7');
    expect(shares()).toEqual(['33', '67']);
    await waitFor(() => expect(previews()).toHaveLength(1));
    // 一格一格改，停下来只算一次。
    weigh('user-1', '3');
    weigh('user-1', '30');
    expect(shares()).toEqual(['50', '50']);
    await waitFor(() => expect(previews()).toHaveLength(2));
    expect(previews()[1]).toMatchObject({
      model: 'model-a',
      route: { id: 7, enabled: true, channels: [{ id: 1, weight: 30 }, { id: 2, weight: 30 }] },
    });
    // 这个接口拒绝不认识的字段。
    expect(previews()[1]).not.toHaveProperty('route.displayIcon');
    expect(changes()).toEqual([]);
  });

  it.each(['weighted', 'round_robin', 'stable_first'] as const)('%s 按协议自动预览，换协议立即清除后移原因和占比', async (routingStrategy) => {
    const routes = [two({ routingStrategy })];
    const reason = 'chat 协议支持情况未知，优先同协议，已后移';
    const messages = deferred<void>();
    serve(routes);
    server.on({
      'POST /api/trpc/routes.preview': async ({ body }: { body: RouteDraftPreview }) => {
        if (body.protocol === 'messages') await messages.promise;
        return previewOf(body, routes, body.protocol === 'chat' ? {
          1: { reason, protocolDisposition: 'deferred', probability: 0 },
          2: { probability: 100 },
        } : undefined);
      },
    });
    const { editor } = await openEditor('/routes?edit=7');
    await waitFor(() => expect(previews()).toHaveLength(1));
    expect(previews()[0]).not.toHaveProperty('protocol');
    expect(editor.getByRole('combobox', { name: '模拟请求协议' }).textContent).toBe('不指定协议');
    await chooseOption('模拟请求协议', 'Chat Completions');
    openChannel('user-1');
    expect(await editor.findByText(reason)).toBeTruthy();
    expect(previews()[1]).toMatchObject({ protocol: 'chat' });
    expect(editor.getByTitle('分到的请求').textContent).toBe('100%');

    await chooseOption('模拟请求协议', 'Messages');
    expect(editor.queryByText(reason)).toBeNull();
    expect(editor.queryByText('100%')).toBeNull();
    await waitFor(() => expect(previews()[2]).toMatchObject({ protocol: 'messages' }));
    expect(editor.getAllByTitle('分到的请求').map((item) => item.textContent)).toEqual(['–', '–']);
    messages.resolve();
    if (routingStrategy === 'weighted') await waitFor(() => expect(shares()).toEqual(['33', '67']));
    else await waitFor(() => expect(editor.getAllByTitle('分到的请求').map((item) => item.textContent)).toEqual(['50%', '50%']));
    expect(editor.queryByRole('button', { name: '保存更改' })).toBeNull();
    expect(changes()).toEqual([]);
  });

  it.each([
    ['round_robin', ['50%', '50%']],
    ['stable_first', ['50%', '50%']],
  ] as const)('%s 看 100 次请求各分到几次', async (routingStrategy, shares) => {
    serve([two({ routingStrategy })]);
    await openEditor('/routes?edit=7');
    await waitFor(() => expect(screen.getAllByTitle('分到的请求').map((item) => item.textContent)).toEqual(shares));
    expect(previews()[0]).toMatchObject({ iterations: 100 });
  });

  it('停用的路由也能先看看启用后怎么分配', async () => {
    serve([two({ enabled: false })]);
    await openEditor('/routes?edit=7');
    await waitFor(() => expect(previews()).toHaveLength(1));
    expect(shares()).toEqual(['33', '67']);
    expect(previews()[0]).toMatchObject({ route: { enabled: true } });
  });

  it('只有一条通道时显示全部请求，不能调整占比', async () => {
    serve([two({ channels: channels(7, { id: 1 }) })]);
    await openEditor('/routes?edit=7');
    await waitFor(() => expect(previews()).toHaveLength(1));
    expect(screen.getByTitle('分到的请求').textContent).toBe('100%');
    expect(screen.queryByRole('spinbutton', { name: / 占比$/ })).toBeNull();
  });

  it('没有可用通道时说明请求会失败', async () => {
    const out = (reason: string) => ({ eligible: false, probability: 0, reason });
    serve([two()], { candidates: { 1: out('冷却中'), 2: out('通道禁用') } });
    await openEditor('/routes?edit=7');
    expect((await screen.findByText('没有可用的通道，请求会失败')).getAttribute('role')).toBe('status');
    expect(screen.getByText('冷却中')).toBeTruthy();
  });

  it('没有算出来时说明原因，不影响编辑，可以重试', async () => {
    serve([two()]);
    server.on({ 'POST /api/trpc/routes.preview': reply(400, { message: '模型映射不是有效的 JSON' }) });
    await openEditor('/routes?edit=7');
    const note = await screen.findByText(/^没有算出占比/);
    expect(note.textContent).toContain('模型映射不是有效的 JSON');
    expect(shares()).toEqual(['33', '67']);
    weigh('user-1', '30');
    expect(shares()).toEqual(['50', '50']);
    expect(screen.getByRole('button', { name: '保存更改' })).toHaveProperty('disabled', false);
    await screen.findByRole('button', { name: '重试' });
    expect(previews()).toHaveLength(2);
    serve([two()]);
    press('重试');
    await waitFor(() => expect(previews()).toHaveLength(3));
    await waitFor(() => expect(screen.queryByText(/^没有算出占比/)).toBeNull());
    expect(shares()).toEqual(['50', '50']);
  });

  it('匹配规则先按第一个模型算，可以换一个', async () => {
    serve([two({ modelPattern: 'model-*' })]);
    server.on({ 'POST /api/trpc/routes.matchModels': rpc({ matches: ['model-a', 'model-b'] }) });
    await openEditor('/routes?edit=7');
    await waitFor(() => expect(previews().map(({ model }) => model)).toEqual(['model-a']));
    const model = screen.getByRole('combobox', { name: '按哪个模型计算占比' });
    fireEvent.keyDown(model, { key: 'ArrowDown' });
    fireEvent.change(model, { target: { value: 'model-b' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    fireEvent.keyDown(model, { key: 'Enter' });
    await waitFor(() => expect(previews().map(({ model }) => model)).toEqual(['model-a', 'model-b']));
  });

  it('刚启用的连接保存好以后再算', async () => {
    const [first, second] = two().channels;
    const routes = [two({ channels: [{ ...first!, account: { ...first!.account, status: 'disabled' } }, second!] })];
    serve(routes);
    const order: string[] = [];
    server.on({
      'POST /api/trpc/accounts.batch': () => {
        order.push('保存连接');
        return accountBatch([1]);
      },
      'POST /api/trpc/routes.preview': ({ body }: { body: RouteDraftPreview }) => {
        order.push('计算占比');
        return previewOf(body, routes);
      },
    });
    await openEditor('/routes?edit=7');
    await waitFor(() => expect(order).toEqual(['计算占比']));
    press('启用连接');
    await waitFor(() => expect(order.length).toBeGreaterThan(2));
    expect(order.slice(0, 3)).toEqual(['计算占比', '保存连接', '计算占比']);
  });
});
