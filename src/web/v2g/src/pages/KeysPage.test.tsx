// @vitest-environment jsdom
import { rpc } from '@/testing/routeRpc';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, onTestFinished } from 'vitest';
import { chooseFromMenu, confirmWith, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { pause } from '@/testing/pause';
import { account, downstreamKey, site, token } from '@/testing/records';
import { KeySummary } from './management/KeySummary';
import { keySwitch } from './management/keyState';
import type { ManagementDownstreamKey } from './management/resourceQueries';
import './management/KeyEditor';
import './management/KeyMetadata';
import './management/KeyStats';
import './management/KeyUsage';
import KeysPage from './KeysPage';

setupPageTests();

const route = ({ id, modelPattern = 'model', displayName = null }: { id: number; modelPattern?: string; displayName?: string | null }) => ({ id, modelPattern, displayName });

const cards = async () => within(await screen.findByRole('list', { name: '密钥' })).getAllByRole('listitem');
const power = (name: string) => screen.getByRole('switch', { name: `启用密钥 ${name}` });
const isOn = (name: string) => power(name).getAttribute('aria-checked') === 'true';
/** 卡片从前到后的顺序。 */
const names = async () =>
  (await cards()).map((card) => within(card).getByRole('switch').getAttribute('aria-label')!.replace('启用密钥 ', ''));
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const alertText = async () => (await screen.findByRole('alert')).textContent;
const pick = (...targets: string[]) => {
  press('批量选择');
  for (const name of targets) fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));
};
const toolbar = () => screen.getByRole('toolbar', { name: '批量操作' });
const batch = (name: string) => fireEvent.click(within(toolbar()).getByRole('button', { name }));

/** 会记住启停和删除的服务端。refused 里的密钥改不了，写着原因。 */
function serve(initial: ManagementDownstreamKey[], refused: Record<number, string> = {}, writing?: Promise<void>) {
  let stored = initial;
  server.on({
    'GET /api/downstream-keys': () => ({ success: true, items: stored }),
    'POST /api/downstream-keys/batch': async ({ body: { ids, action } }: { body: { ids: number[]; action: string } }) => {
      if (writing) await writing;
      const failedItems = ids.flatMap((id) => (refused[id] ? [{ id, message: refused[id] }] : []));
      const successIds = ids.filter((id) => !refused[id]);
      stored = stored.flatMap((key) => {
        if (!successIds.includes(key.id)) return [key];
        return action === 'delete' ? [] : [{ ...key, enabled: action === 'enable', usedRequests: 9 }];
      });
      return { success: true, successIds, failedItems };
    },
  });
}

/** 在可以搜索的下拉框里输入名称，按 Enter 选中。 */
async function selectOption(label: string, name: string) {
  const input = screen.getByRole('combobox', { name: label });
  fireEvent.keyDown(input, { key: 'ArrowDown' });
  await screen.findByRole('option', { name });
  fireEvent.change(input, { target: { value: name } });
  await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
  fireEvent.keyDown(input, { key: 'Enter' });
  await waitFor(() => expect(screen.queryByRole('option')).toBeNull());
}

describe('下游密钥', () => {
  it('停用的密钥排在最后，额度用完的密钥写明原因', async () => {
    server.on({
      'GET /api/downstream-keys': {
        success: true,
        items: [
          downstreamKey({ id: 1, name: '旧脚本', enabled: false }),
          downstreamKey({ id: 2, name: '聊天客户端', maxCost: 10, usedCost: 10 }),
          downstreamKey({ id: 3, name: '命令行' }),
        ],
      },
    });
    renderPage(<KeysPage />);
    const [first, second, third] = await cards();
    expect(within(first!).getByText('聊天客户端')).toBeTruthy();
    expect(within(first!).getByText('额度已用完')).toBeTruthy();
    expect(within(second!).getByText('命令行')).toBeTruthy();
    expect(within(third!).getByText('旧脚本')).toBeTruthy();
  });

  it('复制密钥时读取完整内容，复制好以后在原处说明', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'GET /api/downstream-keys/:id/value': { success: true, key: 'sk-full-value' },
    });
    renderPage(<KeysPage />);
    fireEvent.click(await screen.findByRole('button', { name: '复制密钥 命令行' }));
    expect(await screen.findByText('已复制')).toBeTruthy();
    expect(copied()).toEqual(['sk-full-value']);
  });

  it('浏览器不让写剪贴板时，直接显示完整的密钥', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'GET /api/downstream-keys/:id/value': { success: true, key: 'sk-full-value' },
    });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: () => Promise.reject(new DOMException('没有权限', 'NotAllowedError')) },
    });
    renderPage(<KeysPage />);
    fireEvent.click(await screen.findByRole('button', { name: '复制密钥 命令行' }));
    const usage = await screen.findByRole('dialog', { name: /调用方法/ });
    expect(within(usage).getByText('sk-full-value')).toBeTruthy();
    // 手里已经有完整的密钥，不用再读一次。
    expect(server.requests('GET /api/downstream-keys/:id/value')).toHaveLength(1);
  });

  it('调用方法先显示带星号的密钥；没读到完整的写明原因，重试后换上', async () => {
    let busy = true;
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行', keyMasked: 'sk-a****9f' })] },
      'GET /api/downstream-keys/:id/value': () =>
        busy ? reply(500, { message: '数据库正忙' }) : { success: true, key: 'sk-full-value' },
    });
    renderPage(<KeysPage />);
    fireEvent.click(await screen.findByRole('button', { name: '调用方法' }));
    const usage = within(await screen.findByRole('dialog', { name: /调用方法/ }));
    expect(usage.getByText('sk-a •••• 9f')).toBeTruthy();
    expect((await usage.findByRole('alert')).textContent).toContain('没有读到完整的密钥：数据库正忙');
    busy = false;
    fireEvent.click(usage.getByRole('button', { name: '重试' }));
    expect(await usage.findByText('sk-full-value')).toBeTruthy();
    expect(usage.queryByRole('alert')).toBeNull();
  });

  it('删除前要确认；服务器拒绝时说明原因，密钥还在', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'DELETE /api/downstream-keys/:id': reply(409, { message: '密钥正在使用' }),
    });
    renderPage(<KeysPage />);
    await cards();
    await chooseFromMenu('命令行', '删除');
    expect(server.writes()).toEqual([]);
    await confirmWith('删除密钥');
    expect((await screen.findByRole('alert')).textContent).toContain('密钥正在使用');
    expect(server.writes()).toEqual(['DELETE /api/downstream-keys/3']);
    expect(await cards()).toHaveLength(1);
  });

  it('创建密钥后显示完整密钥和调用地址', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 1, groupName: '团队' })] },
      'POST /api/downstream-keys': { success: true },
    });
    renderPage(<KeysPage />);
    await cards();
    fireEvent.click(screen.getByRole('button', { name: '创建密钥' }));
    const editor = await screen.findByRole('dialog', { name: '创建下游密钥' });
    fireEvent.change(within(editor).getByLabelText('密钥名称'), { target: { value: '命令行' } });
    fireEvent.click(within(editor).getByRole('button', { name: '创建密钥' }));
    const usage = await screen.findByRole('dialog', { name: /密钥已创建/ });
    const { key, name } = server.requests('POST /api/downstream-keys')[0]!.body as { key: string; name: string };
    expect(name).toBe('命令行');
    expect(within(usage).getByText(key)).toBeTruthy();
    expect(within(usage).getByText(`${window.location.origin}/v1`)).toBeTruthy();
  });

  it('第一把密钥默认填好“默认密钥”且焦点在名称框，可以直接创建', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [] },
      'POST /api/downstream-keys': { success: true },
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?create=1' });
    const editor = await screen.findByRole('dialog', { name: '创建下游密钥' });
    const nameInput = within(editor).getByLabelText<HTMLInputElement>('密钥名称');
    expect(nameInput.value).toBe('默认密钥');
    expect(document.activeElement).toBe(nameInput);
    fireEvent.click(within(editor).getByRole('button', { name: '创建密钥' }));
    await screen.findByRole('dialog', { name: /密钥已创建/ });
    expect(server.requests('POST /api/downstream-keys')[0]!.body).toMatchObject({ name: '默认密钥' });
  });

  it('只改额度时，其他限制原样保存，不用先读取路由和站点', async () => {
    const limits = {
      expiresAt: '2099-01-02T03:04:56.000Z',
      allowedRouteIds: [7],
      excludedSiteIds: [8],
      siteWeightMultipliers: { 9: 1.5 },
      excludedCredentialRefs: [{ kind: 'account_token' as const, siteId: 1, accountId: 2, tokenId: 3 }],
    };
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行', maxCost: 5, ...limits })] },
      'GET /api/trpc/catalog.models': { models: [] },
      'GET /api/trpc/routes.choices': rpc([]),
      'GET /api/sites': [],
      'GET /api/accounts': { accounts: [] },
      'GET /api/account-tokens': [],
      'GET /api/downstream-keys/:id/trend': { success: true, buckets: [] },
      'PUT /api/downstream-keys/:id': { success: true },
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?edit=3' });
    const editor = await screen.findByRole('dialog', { name: '编辑下游密钥' });
    fireEvent.click(within(editor).getByRole('button', { name: '路由与站点' }));
    // 已经不存在的路由和站点写编号，保留在密钥上。
    expect(await within(editor).findByRole('button', { name: '移除 #7' })).toBeTruthy();
    expect(within(editor).getByRole('spinbutton', { name: '#9 的权重倍数' })).toBeTruthy();
    fireEvent.change(within(editor).getByRole('spinbutton', { name: /^额度上限/ }), { target: { value: '20' } });
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect(await screen.findByText('密钥已保存')).toBeTruthy();
    expect(server.requests('PUT /api/downstream-keys/:id')[0]!.body).toMatchObject({ maxCost: 20, ...limits });
  });

  it('可用路由、排除站点和凭据按名称选择，提交时换成编号', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'GET /api/trpc/routes.choices': rpc([route({ id: 7, displayName: '聊天' }), route({ id: 8, displayName: '绘图' })]),
      'GET /api/sites': [site({ id: 1, name: '甲站' }), site({ id: 2, name: '乙站' })],
      'GET /api/accounts': { accounts: [account({ id: 4, siteId: 2, displayName: '备用', site: site({ id: 2, name: '乙站' }) })] },
      'GET /api/account-tokens': [token({ id: 5, accountId: 6, name: '低价' })],
      'GET /api/downstream-keys/:id/trend': { success: true, buckets: [] },
      'PUT /api/downstream-keys/:id': { success: true },
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?edit=3' });
    fireEvent.click(await screen.findByRole('button', { name: '路由与站点' }));
    await screen.findByRole('combobox', { name: '可用路由' });
    await selectOption('可用路由', '绘图');
    await selectOption('排除站点', '甲站');
    await selectOption('排除凭据', '备用 乙站');
    await selectOption('站点权重倍数', '乙站');
    fireEvent.change(await screen.findByRole('spinbutton', { name: '乙站 的权重倍数' }), { target: { value: '0.5' } });
    fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.requests('PUT /api/downstream-keys/:id')[0]!.body).toMatchObject({
      allowedRouteIds: [8],
      excludedSiteIds: [1],
      excludedCredentialRefs: [{ kind: 'default_api_key', siteId: 2, accountId: 4 }],
      siteWeightMultipliers: { 2: 0.5 },
    });
  });

  it('用量统计可以换时间范围，并能跳到这把密钥的日志', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'GET /api/downstream-keys/:id/trend': ({ query }: { query: URLSearchParams }) => ({
        success: true,
        range: query.get('range'),
        item: { id: 3, name: '命令行' },
        bucketSeconds: 3600,
        buckets:
          query.get('range') === '24h'
            ? []
            : [{ startUtc: new Date().toISOString(), totalRequests: 8, successRequests: 6, failedRequests: 2, successRate: 75, totalTokens: 900, totalCost: 1.5 }],
      }),
    });
    renderPage(<KeysPage />);
    await cards();
    await chooseFromMenu('命令行', '用量与设置');
    const drawer = await screen.findByRole('region', { name: '用量' });
    expect(await within(drawer).findByText('0')).toBeTruthy();
    fireEvent.click(within(drawer).getByRole('button', { name: '7 天' }));
    expect(await within(drawer).findByText('成功率')).toBeTruthy();
    expect(drawer.textContent).toContain('75%');
    expect(within(drawer).getByText('2 次失败')).toBeTruthy();
    expect(within(drawer).getByText('使用日志').closest('a')?.getAttribute('href')).toBe('/logs?keyId=3');
  });

  it('批量追加标签时不动原来的分组', async () => {
    server.on({
      'GET /api/downstream-keys': {
        success: true,
        items: [downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })],
      },
      'POST /api/downstream-keys/batch': { success: true, successIds: [1, 2], failedItems: [] },
    });
    renderPage(<KeysPage />);
    await cards();
    fireEvent.click(screen.getByRole('button', { name: '批量选择' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: '选择 甲' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 乙' }));
    fireEvent.click(screen.getByRole('button', { name: '分组和标签' }));
    const editor = await screen.findByRole('dialog', { name: '分组和标签' });
    fireEvent.change(within(editor).getByRole('textbox', { name: '追加标签' }), { target: { value: '测试' } });
    fireEvent.click(within(editor).getByRole('button', { name: '添加' }));
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect(await screen.findByText('分组和标签已更新')).toBeTruthy();
    expect(server.requests('POST /api/downstream-keys/batch')[0]!.body).toEqual({
      ids: [1, 2],
      action: 'updateMetadata',
      groupOperation: 'keep',
      tagOperation: 'append',
      tags: ['测试'],
    });
  });

  it.each([
    { failedItems: [{ id: 2, message: '数据库正忙' }], reason: '数据库正忙' },
    { failedItems: [], reason: '服务端未确认完成' },
  ])('分组未改成时在编辑器里写明“$reason”，再保存一次只改未完成的密钥', async ({ failedItems, reason }) => {
    let retry = false;
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })] },
      'POST /api/downstream-keys/batch': () => retry
        ? { success: true, successIds: [2], failedItems: [] }
        : { success: true, successIds: [1], failedItems },
    });
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙');
    batch('分组和标签');
    const editor = await screen.findByRole('dialog', { name: '分组和标签' });
    fireEvent.click(within(editor).getByRole('button', { name: '清除分组' }));
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect((await within(editor).findByRole('alert')).textContent).toContain(`乙: ${reason}`);
    expect(within(editor).getByText('1 把密钥')).toBeTruthy();
    retry = true;
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect(await screen.findByText('分组和标签已更新')).toBeTruthy();
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => (body as { ids: number[] }).ids)).toEqual([[1, 2], [2]]);
    await waitFor(() => expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull());
  });

  it('改分组时要填写名称', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })] },
    });
    renderPage(<KeysPage />);
    await cards();
    fireEvent.click(screen.getByRole('button', { name: '批量选择' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: '选择 甲' }));
    fireEvent.click(screen.getByRole('button', { name: '分组和标签' }));
    const editor = await screen.findByRole('dialog', { name: '分组和标签' });
    fireEvent.click(within(editor).getByRole('button', { name: '改为' }));
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect((await within(editor).findByRole('alert')).textContent).toContain('请填写分组名称');
    expect(server.writes()).toEqual([]);
  });

  function serveSummary(keys: ManagementDownstreamKey[]) {
    serve(keys);
    server.on({
      'GET /api/downstream-keys/summary': ({ query }: { query: URLSearchParams }) => ({
        success: true, range: query.get('range'),
        items: keys.map(({ id }) => ({ id, rangeUsage: {
          totalRequests: id * 100, totalTokens: id * 50, totalCost: id,
          unknownTokensRequests: 0, unknownCostRequests: 0, usageUnavailable: false,
        } })),
      }),
    });
  }
  const search = (value: string) => fireEvent.change(screen.getByLabelText('搜索密钥'), { target: { value } });
  const summaryCost = async (cost: number) => {
    const summary = within(await screen.findByRole('region', { name: '用量汇总' }));
    expect(await summary.findByText('$' + cost.toFixed(2))).toBeTruthy();
  };

  it.each(['zh', 'en'])('汇总分开标明无请求、完整、全部未知、部分未知和不可统计的用量（%s）', async (language) => {
    localStorage.setItem('app_language', language);
    const known = { totalRequests: 2, totalTokens: 47, totalCost: 1.23, unknownTokensRequests: 0, unknownCostRequests: 0, usageUnavailable: false };
    const empty = { ...known, totalRequests: 0, totalTokens: 0, totalCost: 0 };
    const unknown = { ...empty, totalRequests: 2, unknownTokensRequests: 2, unknownCostRequests: 2 };
    server.on({
      'GET /api/downstream-keys/summary': {
        success: true, range: '24h',
        items: [empty, known, unknown, { ...empty, usageUnavailable: true }, { ...unknown, totalCost: 2.5, unknownCostRequests: 1 }]
          .map((rangeUsage, id) => ({ id, rangeUsage })),
      },
    });
    const show = (ids: number[]) => renderPage(<KeySummary ids={ids} range="24h" onRangeChange={() => {}} />);
    const unknownLabel = language === 'en' ? 'Unknown' : '未知';
    const noCalls = show([0]);
    await screen.findByText('$0.00');
    expect(screen.getAllByText('0')).toHaveLength(2);
    noCalls.unmount();
    const complete = show([1]);
    await screen.findByText('$1.23');
    expect(screen.getByText('47')).toBeTruthy();
    expect(screen.queryByText(unknownLabel)).toBeNull();
    complete.unmount();
    const notReported = show([2]);
    expect(await screen.findAllByText(unknownLabel)).toHaveLength(2);
    expect(screen.queryByText('$0.00')).toBeNull();
    expect(screen.queryByText('0')).toBeNull();
    notReported.unmount();
    const mixed = show([1, 2]);
    await screen.findByText('$1.23');
    expect(screen.getByText('47')).toBeTruthy();
    expect(screen.getAllByText(language === 'en' ? 'Unknown for 2 requests' : '另有 2 次请求未知')).toHaveLength(2);
    mixed.unmount();
    const unavailable = show([3]);
    expect(await screen.findAllByText(unknownLabel)).toHaveLength(3);
    expect(screen.queryByText('$0.00')).toBeNull();
    unavailable.unmount();
    show([4]);
    await screen.findByText('$2.50');
    expect(screen.getByText(unknownLabel)).toBeTruthy();
    expect(screen.getByText(language === 'en' ? 'Unknown for 1 request' : '另有 1 次请求未知')).toBeTruthy();
  });

  it('授权路由加载时不把编号当作路由名，返回后只停用真正选中的密钥', async () => {
    const loading = pause();
    serveSummary(['任务 91923', '甲', '乙', '丙', '丁', '戊'].map((name, index) =>
      downstreamKey({ id: index + 1, name, allowedRouteIds: index === 1 || index === 2 ? [91923] : [] })));
    server.on({
      'GET /api/trpc/routes.choices': async () => {
        await loading.done;
        return rpc([route({ id: 91923, displayName: 'Payroll' })]);
      },
    });
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    press('批量选择');
    search('91923');
    try {
      await waitFor(() => expect(server.requests('GET /api/trpc/routes.choices')).toHaveLength(1));
      expect(await names()).toEqual(['任务 91923']);
      await summaryCost(1);
      fireEvent.click(screen.getByRole('checkbox', { name: '选择 任务 91923' }));
      expect(within(toolbar()).queryByRole('button', { name: '全选本页' })).toBeNull();
    } finally {
      loading.finish();
    }
    search('Payroll');
    await summaryCost(5);
    expect(await names()).toEqual(['甲', '乙']);
    search('91923');
    await summaryCost(1);
    expect(await names()).toEqual(['任务 91923']);
    expect(toolbar().textContent).toContain('已选 1');
    batch('停用');
    await screen.findByText('已停用 1 把密钥');
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [1], action: 'disable' },
    ]);
  });

  it('只有三把未打标签的密钥时也能搜索授权路由的名称和模型模式', async () => {
    serve([
      downstreamKey({ id: 1, name: '甲' }),
      downstreamKey({ id: 2, name: '乙', allowedRouteIds: [7] }),
      downstreamKey({ id: 3, name: '丙', allowedRouteIds: [8] }),
    ]);
    server.on({ 'GET /api/trpc/routes.choices': rpc([
      route({ id: 7, displayName: 'Payroll' }), route({ id: 8, modelPattern: 'chat-*' }),
    ]) });
    renderPage(<KeysPage />);
    await cards();
    expect(screen.getByRole('searchbox', { name: '搜索密钥' })).toBeTruthy();
    search('Payroll');
    await waitFor(async () => expect(await names()).toEqual(['乙']));
    search('chat-*');
    await waitFor(async () => expect(await names()).toEqual(['丙']));
  });

  it('从文本改搜多个标签时汇总跟随搜索，批量操作仍包含被搜索隐藏的已选密钥', async () => {
    serveSummary([['VIP'], ['Staff'], [], [], [], []].map((tags, index) =>
      downstreamKey({ id: index + 1, name: '业务 ' + (index + 1), tags })));
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    pick('业务 1', '业务 4');
    search('vip');
    await summaryCost(1);
    expect(await names()).toEqual(['业务 1']);
    expect(toolbar().textContent).toContain('已选 2');
    search('vip,staff');
    await summaryCost(3);
    expect(await names()).toEqual(['业务 1', '业务 2']);
    expect(toolbar().textContent).toContain('已选 2');
    batch('停用');
    await screen.findByText('已停用 2 把密钥');
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [1, 4], action: 'disable' },
    ]);
    search('');
    await summaryCost(21);
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    expect(['业务 1', '业务 2', '业务 4'].map(isOn)).toEqual([false, true, false]);
  });

  it('按授权路由名、正则和无效正则的字面值搜索，汇总使用完全相同的结果', async () => {
    serveSummary(Array.from({ length: 6 }, (_, index) => downstreamKey({
      id: index + 1, name: index === 4 ? '字面 /[/' : '业务 ' + (index + 1), allowedRouteIds: index === 2 ? [7] : [],
    })));
    server.on({ 'GET /api/trpc/routes.choices': rpc([route({ id: 7, displayName: 'Payroll' })]) });
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    search('payroll');
    await summaryCost(3);
    expect(await names()).toEqual(['业务 3']);
    search('/^业务 [24]/');
    await summaryCost(6);
    expect(await names()).toEqual(['业务 2', '业务 4']);
    search('/[/');
    await summaryCost(5);
    expect(await names()).toEqual(['字面 /[/']);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it.each([
    { scenario: '只有一个标签和多把无标签密钥', assigned: [[], ['only'], [], [], [], []] },
    { scenario: '不到六把密钥但各有不同标签', assigned: [['other'], ['only']] },
  ])('标签能缩小范围就提供筛选，汇总只保留匹配项（$scenario）', async ({ assigned }) => {
    serveSummary(assigned.map((tags, index) => downstreamKey({
      id: index + 1, name: '业务 ' + (index + 1), tags,
    })));
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    press('筛选');
    fireEvent.click(within(await screen.findByRole('group', { name: '标签' })).getByRole('button', { name: 'only' }));
    await summaryCost(2);
    expect(await names()).toEqual(['业务 2']);
  });

  it('标签不分大小写去重，任一、全部和输入多个标签的汇总与列表一致', async () => {
    serveSummary([['VIP'], ['vip', 'Staff'], ['staff'], [], [], []].map((tags, index) =>
      downstreamKey({ id: index + 1, name: '业务 ' + (index + 1), tags })));
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    press('筛选');
    const tags = within(await screen.findByRole('group', { name: '标签' }));
    const matches = tags.getAllByRole('button', { name: /^vip$/i });
    expect(matches).toHaveLength(1);
    fireEvent.click(matches[0]!);
    await summaryCost(3);
    expect(await names()).toEqual(['业务 1', '业务 2']);
    fireEvent.click(tags.getByRole('button', { name: /^staff$/i }));
    await summaryCost(6);
    expect(await names()).toEqual(['业务 1', '业务 2', '业务 3']);
    press('全部标签');
    await summaryCost(2);
    expect(await names()).toEqual(['业务 2']);
    press('任一标签');
    fireEvent.click(tags.getByRole('button', { name: /^staff$/i }));
    search('sTaff，vip');
    await summaryCost(6);
    expect(await names()).toEqual(['业务 1', '业务 2', '业务 3']);
  });

  it('搜索无匹配项再清空时仍汇总最近 7 天', async () => {
    serveSummary(Array.from({ length: 6 }, (_, id) => downstreamKey({ id: id + 1, name: '密钥 ' + id })));
    renderPage(<KeysPage />);
    await cards();
    press('用量汇总');
    await summaryCost(21);
    press('7 天');
    const lastRange = () => server.requests('GET /api/downstream-keys/summary').at(-1)?.query.get('range');
    await waitFor(() => expect(lastRange()).toBe('7d'));
    search('没有这种密钥');
    await waitFor(() => expect(screen.queryByRole('list', { name: '密钥' })).toBeNull());
    search('');
    await summaryCost(21);
    expect(lastRange()).toBe('7d');
  });

  it('按标签和搜索条件汇总时间范围内的用量，缺少某把密钥的统计时不显示虚假的合计', async () => {
    serve([
      downstreamKey({ id: 1, name: '开发甲', tags: ['正式', '客户端'] }),
      downstreamKey({ id: 2, name: '开发乙', tags: ['正式'] }),
      downstreamKey({ id: 3, name: '运维', tags: ['正式', '客户端'] }),
    ]);
    server.on({
      'GET /api/downstream-keys/summary': ({ query }: { query: URLSearchParams }) => ({
        success: true,
        range: query.get('range'),
        items: query.get('range') === '7d' ? [] : [1, 2, 3].map((id) => ({
          id, rangeUsage: { totalRequests: id * 100, totalTokens: id * 50, totalCost: id * 12.34, unknownTokensRequests: 0, unknownCostRequests: 0, usageUnavailable: false },
        })),
      }),
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?tags=["正式","客户端"]&tagMatch=all&q=开发' });
    expect(await names()).toEqual(['开发甲']);
    press('用量汇总');
    const summary = within(await screen.findByRole('region', { name: '用量汇总' }));
    expect(await summary.findByText('100')).toBeTruthy();
    expect(summary.getByText('$12.34')).toBeTruthy();
    expect(server.requests('GET /api/downstream-keys/summary')[0]?.query.get('view')).toBe('management');
    fireEvent.click(summary.getByRole('button', { name: '7 天' }));
    expect(await summary.findByText('部分密钥缺少用量记录，请刷新后重试')).toBeTruthy();
    expect(summary.queryByText('$12.34')).toBeNull();
  });

  it('密钥较多时按标签筛选', async () => {
    server.on({
      'GET /api/downstream-keys': {
        success: true,
        items: Array.from({ length: 6 }, (_, index) =>
          downstreamKey({ id: index + 1, name: `密钥 ${index + 1}`, tags: index === 2 ? ['测试', '正式'] : ['正式'] })),
      },
    });
    renderPage(<KeysPage />);
    expect(await cards()).toHaveLength(6);
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    fireEvent.click(within(await screen.findByRole('group', { name: '标签' })).getByRole('button', { name: '测试' }));
    const [only, ...others] = await cards();
    expect(others).toEqual([]);
    expect(within(only!).getByText('密钥 3')).toBeTruthy();
    fireEvent.click(within(screen.getByRole('group', { name: '标签' })).getByRole('button', { name: '正式' }));
    expect(await cards()).toHaveLength(6);
    fireEvent.click(screen.getByRole('button', { name: '全部标签' }));
    expect(await names()).toEqual(['密钥 3']);
    fireEvent.click(screen.getByRole('button', { name: '任一标签' }));
    expect(await cards()).toHaveLength(6);
  });
});

describe('启用和停用', () => {
  it('一拨就显示结果，没保存上的弹回来写明原因，重试成功后消失', async () => {
    serve([downstreamKey({ id: 3, name: '命令行' })], { 3: '数据库正忙' });
    renderPage(<KeysPage />);
    await cards();
    fireEvent.click(power('命令行'));
    expect(isOn('命令行')).toBe(false);
    expect(await alertText()).toContain('没有停用：数据库正忙');
    expect(isOn('命令行')).toBe(true);
    serve([downstreamKey({ id: 3, name: '命令行' })]);
    press('重试');
    expect(isOn('命令行')).toBe(false);
    expect(screen.queryByRole('alert')).toBeNull();
    // 重新读到的也是停用。
    expect(await screen.findByText('9 次请求')).toBeTruthy();
    expect(isOn('命令行')).toBe(false);
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [3], action: 'disable' },
      { ids: [3], action: 'disable' },
    ]);
  });

  it('刚停用的留在原处，换了筛选才排到最后', async () => {
    serve(['甲', '乙', '丙', '丁', '戊', '己'].map((name, index) => downstreamKey({ id: index + 1, name })));
    renderPage(<KeysPage />);
    expect(await names()).toEqual(['甲', '乙', '丙', '丁', '戊', '己']);
    fireEvent.click(power('甲'));
    expect(await screen.findByText('9 次请求')).toBeTruthy();
    expect(await names()).toEqual(['甲', '乙', '丙', '丁', '戊', '己']);
    press(/^已停用/);
    await waitFor(async () => expect(await names()).toEqual(['甲']));
    press(/^全部/);
    await waitFor(async () => expect(await names()).toEqual(['乙', '丙', '丁', '戊', '己', '甲']));
  });

  it.each([true, false])('单独停用甲期间批量停用甲乙，复用甲的回执，甲保存失败为 %s', async (fails) => {
    const writing = pause();
    const refused: Record<number, string> = fails ? { 1: '密钥已被修改' } : {};
    serve([downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })], refused, writing.done);
    renderPage(<KeysPage />);
    await cards();
    const requests = () => server.requests('POST /api/downstream-keys/batch').map(({ body }) => body);
    const first = { ids: [1], action: 'disable' };
    const second = { ids: [2], action: 'disable' };
    fireEvent.click(power('甲'));
    try {
      await waitFor(() => expect(requests()).toEqual([first]));
      pick('甲', '乙');
      batch('停用');
      expect(toolbar().textContent).toContain('已选 2');
      expect(requests()).toEqual([first]);
    } finally {
      writing.finish();
    }
    await screen.findByText(fails ? '已停用 1 把密钥' : '已停用 2 把密钥');
    expect(requests()).toEqual([first, second]);
    expect(['甲', '乙'].map(isOn)).toEqual([fails, false]);
    if (fails) {
      expect(await alertText()).toBe('1 把密钥没有停用甲密钥已被修改');
      expect(toolbar().textContent).toContain('已选 1');
      expect(screen.getByRole('checkbox', { name: '选择 甲' }).getAttribute('aria-checked')).toBe('true');
      expect(screen.getByRole('checkbox', { name: '选择 乙' }).getAttribute('aria-checked')).toBe('false');
      delete refused[1];
      batch('停用');
      await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
      await waitFor(() => expect(requests()).toEqual([first, second, first]));
    }
    await waitFor(() => expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull());
    expect(['甲', '乙'].map(isOn)).toEqual([false, false]);
  });

  it('批量停用收到逐项失败后继续，下一批请求中断时停下，重试只提交未完成的密钥', async () => {
    const limit = keySwitch.atOnce;
    keySwitch.atOnce = 2;
    onTestFinished(() => { keySwitch.atOnce = limit; });
    const names = ['甲', '乙', '丙', '丁', '戊'];
    const keys = names.map((name, index) => downstreamKey({ id: index + 1, name }));
    const writing = pause();
    const requests = () => server.requests('POST /api/downstream-keys/batch').map(({ body }) => (body as { ids: number[] }).ids);
    server.on({
      'GET /api/downstream-keys': () => ({ success: true, items: keys }),
      'POST /api/downstream-keys/batch': async () => {
        if (requests().length === 1) {
          keys[0] = { ...keys[0]!, enabled: false };
          return { success: true, successIds: [1], failedItems: [{ id: 2, message: '密钥已被修改' }] };
        }
        await writing.done;
        return reply(503, { message: '数据库正忙' });
      },
    });
    renderPage(<KeysPage />);
    await cards();
    pick(...names);
    batch('停用');
    try {
      await waitFor(() => expect(requests()).toEqual([[1, 2], [3, 4]]));
      expect(names.map(isOn)).toEqual([false, false, false, false, false]);
    } finally {
      writing.finish();
    }
    expect(await alertText()).toBe('4 把密钥没有停用乙密钥已被修改丙数据库正忙丁数据库正忙戊前一批操作中断，尚未提交');
    expect(requests()).toEqual([[1, 2], [3, 4]]);
    expect(names.map(isOn)).toEqual([false, true, true, true, true]);
    expect(toolbar().textContent).toContain('已选 4');
    serve(keys);
    batch('停用');
    await screen.findByText('已停用 4 把密钥');
    expect(requests()).toEqual([[1, 2], [3, 4], [2, 3], [4, 5]]);
    expect(names.map(isOn)).toEqual([false, false, false, false, false]);
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('批量停用跳过原来就停用的密钥，连点后没停成的继续选着，重试只提交失败项', async () => {
    const refused: Record<number, string> = { 2: '密钥已被修改' };
    serve(
      [
        downstreamKey({ id: 1, name: '甲' }),
        downstreamKey({ id: 2, name: '乙' }),
        downstreamKey({ id: 3, name: '丙', enabled: false }),
      ],
      refused,
    );
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙', '丙');
    batch('停用');
    batch('停用');
    expect(await alertText()).toBe('1 把密钥没有停用乙密钥已被修改');
    expect(await screen.findByText('已停用 2 把密钥')).toBeTruthy();
    expect(['甲', '乙', '丙'].map(isOn)).toEqual([false, true, false]);
    expect(toolbar().textContent).toContain('已选 1');
    expect(screen.getByRole('checkbox', { name: '选择 乙' }).getAttribute('aria-checked')).toBe('true');
    expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
    delete refused[2];
    batch('停用');
    expect(await screen.findByText('已停用 1 把密钥')).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    expect(['甲', '乙', '丙'].map(isOn)).toEqual([false, false, false]);
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [1, 2], action: 'disable' },
      { ids: [2], action: 'disable' },
    ]);
  });

  it.each([
    { receipt: { successIds: [], failedItems: [] }, reason: '服务端未确认完成' },
    { receipt: { failedItems: [] }, reason: '服务端未确认完成' },
    { receipt: { successIds: [1], failedItems: [{ id: 1 }] }, reason: '操作失败' },
  ])('批量启用时未成功的密钥弹回并保留选中，回执为 $receipt', async ({ receipt, reason }) => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [
        downstreamKey({ id: 1, name: '甲', enabled: false }),
        downstreamKey({ id: 2, name: '乙' }),
      ] },
      'POST /api/downstream-keys/batch': { success: true, ...receipt },
    });
    renderPage(<KeysPage />);
    await cards();
    pick('甲');
    batch('启用');
    expect(isOn('甲')).toBe(true);
    expect(await alertText()).toBe(`1 把密钥没有启用甲${reason}`);
    expect(screen.queryByText('已启用 1 把密钥')).toBeNull();
    expect(isOn('甲')).toBe(false);
    expect(screen.getByRole('checkbox', { name: '选择 甲' }).getAttribute('aria-checked')).toBe('true');
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [1], action: 'enable' },
    ]);
  });

  it('重置用量缺少成功名单时保留所有选择，逐项显示未确认和失败原因', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })] },
      'POST /api/downstream-keys/batch': { success: true, failedItems: [{ id: 2 }] },
    });
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙');
    batch('重置用量');
    const confirm = await screen.findByRole('dialog', { name: /重置所选/ });
    fireEvent.click(within(confirm).getByRole('button', { name: '重置用量' }));
    expect(await alertText()).toBe('部分操作未完成甲服务端未确认完成乙操作失败');
    expect(toolbar().textContent).toContain('已选 2');
    expect(screen.queryByText('用量已重置')).toBeNull();
    expect(server.requests('POST /api/downstream-keys/batch')[0]?.body).toEqual({ ids: [1, 2], action: 'resetUsage' });
  });

  it('批量删除要先确认，没删掉的继续选着并写明原因', async () => {
    serve([downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })], { 2: '密钥正在使用' });
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙');
    batch('删除');
    const confirm = await screen.findByRole('button', { name: '删除密钥' });
    expect(server.writes()).toEqual([]);
    fireEvent.click(confirm);
    expect(await alertText()).toBe('部分操作未完成乙密钥正在使用');
    await waitFor(async () => expect(await names()).toEqual(['乙']));
    expect(toolbar().textContent).toContain('已选 1');
  });

  it('手机上没有开关，在菜单里停用', async () => {
    serve([downstreamKey({ id: 3, name: '命令行' })]);
    renderPage(<KeysPage />, { width: 390 });
    await cards();
    await chooseFromMenu('命令行', '停用');
    await waitFor(() =>
      expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([{ ids: [3], action: 'disable' }]),
    );
  });
});
