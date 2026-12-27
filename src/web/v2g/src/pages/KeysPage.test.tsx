// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { chooseFromMenu, confirmWith, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, downstreamKey, route, site, token } from '@/testing/records';
import type { ManagementDownstreamKey } from './management/resourceQueries';
import './management/KeyEditor';
import './management/KeyMetadata';
import './management/KeyStats';
import './management/KeyUsage';
import KeysPage from './KeysPage';

setupPageTests();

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
function serve(initial: ManagementDownstreamKey[], refused: Record<number, string> = {}) {
  let stored = initial;
  server.on({
    'GET /api/downstream-keys': () => ({ success: true, items: stored }),
    'POST /api/downstream-keys/batch': ({ body: { ids, action } }: { body: { ids: number[]; action: string } }) => {
      const failedItems = ids.flatMap((id) => (refused[id] ? [{ id, message: refused[id] }] : []));
      const successIds = ids.filter((id) => !refused[id]);
      const updatedAt = action === 'disable' ? '2026-12-01T12:00:00.001Z' : '2026-12-01T12:00:00.002Z';
      stored = stored.flatMap((key) => {
        if (!successIds.includes(key.id)) return [key];
        return action === 'delete' ? [] : [{ ...key, enabled: action === 'enable', usedRequests: 9, updatedAt }];
      });
      const updatedAtById = action === 'delete' ? {} : Object.fromEntries(successIds.map(id => [id, updatedAt]));
      return { success: true, successIds, failedItems, updatedAtById };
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
      'GET /api/models/marketplace': { models: [] },
      'GET /api/routes/summary': [],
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
      'GET /api/routes/summary': [route({ id: 7, displayName: '聊天' }), route({ id: 8, displayName: '绘图' })],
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

  it('几把没改成时留在编辑器里写明原因，再保存一次只改它们', async () => {
    let refused = [{ id: 2, message: '数据库正忙' }];
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 1, name: '甲' }), downstreamKey({ id: 2, name: '乙' })] },
      'POST /api/downstream-keys/batch': () => ({ success: true, successIds: [1], failedItems: refused }),
    });
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙');
    batch('分组和标签');
    const editor = await screen.findByRole('dialog', { name: '分组和标签' });
    fireEvent.click(within(editor).getByRole('button', { name: '清除分组' }));
    fireEvent.click(within(editor).getByRole('button', { name: '保存更改' }));
    expect((await within(editor).findByRole('alert')).textContent).toContain('乙: 数据库正忙');
    expect(within(editor).getByText('1 把密钥')).toBeTruthy();
    refused = [];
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

  it('密钥较多时按标签筛选', async () => {
    server.on({
      'GET /api/downstream-keys': {
        success: true,
        items: Array.from({ length: 6 }, (_, index) =>
          downstreamKey({ id: index + 1, name: `密钥 ${index + 1}`, tags: [index === 2 ? '测试' : '正式'] })),
      },
    });
    renderPage(<KeysPage />);
    expect(await cards()).toHaveLength(6);
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    fireEvent.click(within(await screen.findByRole('group', { name: '标签' })).getByRole('button', { name: '测试' }));
    const [only, ...others] = await cards();
    expect(others).toEqual([]);
    expect(within(only!).getByText('密钥 3')).toBeTruthy();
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

  it('批量停用可以撤销，原来就停用的不受影响；没停成的继续选着', async () => {
    serve(
      [
        downstreamKey({ id: 1, name: '甲' }),
        downstreamKey({ id: 2, name: '乙' }),
        downstreamKey({ id: 3, name: '丙', enabled: false }),
      ],
      { 2: '密钥已被修改' },
    );
    renderPage(<KeysPage />);
    await cards();
    pick('甲', '乙', '丙');
    batch('停用');
    expect(await alertText()).toBe('1 把密钥没有停用乙密钥已被修改');
    expect(await screen.findByText('已停用 2 把密钥')).toBeTruthy();
    expect(['甲', '乙', '丙'].map(isOn)).toEqual([false, true, false]);
    expect(toolbar().textContent).toContain('已选 1');
    expect(screen.getByRole('checkbox', { name: '选择 乙' }).getAttribute('aria-checked')).toBe('true');
    press('撤销');
    expect(await screen.findByText('已撤销')).toBeTruthy();
    expect(['甲', '乙', '丙'].map(isOn)).toEqual([true, true, false]);
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [1, 2], action: 'disable' },
      { ids: [1], action: 'enable', expectedUpdatedAt: { 1: '2026-12-01T12:00:00.001Z' } },
    ]);
  });

  it('旧版服务端没有返回更新时间时，不发送无条件撤销', async () => {
    let enabled = true;
    server.on({
      'GET /api/downstream-keys': () => ({
        success: true, items: [downstreamKey({ id: 1, name: '甲', enabled }), downstreamKey({ id: 2 })],
      }),
      'POST /api/downstream-keys/batch': () => {
        enabled = false;
        return { success: true, successIds: [1], failedItems: [] };
      },
    });
    renderPage(<KeysPage />);
    await cards();
    pick('甲');
    batch('停用');
    await screen.findByText('已停用 1 把密钥');
    press('撤销');
    expect((await screen.findByRole('alertdialog')).textContent).toContain('没有撤销甲未收到密钥更新时间，无法撤销');
    expect(server.requests('POST /api/downstream-keys/batch')).toHaveLength(1);
    expect(isOn('甲')).toBe(false);
  });

  it.each([false, true])('批量撤销使用提交回执里的时间，跨标签页冲突为 %s', async (conflict) => {
    const committed = '2026-12-01T12:00:00.001Z';
    const newer = '2026-12-01T12:00:00.003Z';
    let key = downstreamKey({ id: 3, name: '命令行', updatedAt: '2026-12-01T12:00:00.000Z' });
    server.on({
      'GET /api/downstream-keys': () => ({ success: true, items: [key, downstreamKey({ id: 4 })] }),
      'POST /api/downstream-keys/batch': ({ body }: { body: { action: string; expectedUpdatedAt?: Record<string, string> } }) => {
        if (body.action === 'disable') {
          // 列表刷新时另一端可能已经把它启用又停用了，不能把新时间当成本次提交的时间。
          key = { ...key, enabled: false, usedRequests: 9, updatedAt: conflict ? newer : committed };
          return { success: true, successIds: [3], failedItems: [], updatedAtById: { 3: committed } };
        }
        if (body.expectedUpdatedAt?.[3] !== key.updatedAt) {
          return { success: true, successIds: [], failedItems: [{ id: 3, message: '密钥状态已变化，无法撤销' }], updatedAtById: {} };
        }
        key = { ...key, enabled: true, updatedAt: newer };
        return { success: true, successIds: [3], failedItems: [], updatedAtById: { 3: newer } };
      },
    });
    renderPage(<KeysPage />);
    await cards();
    pick('命令行');
    batch('停用');
    await screen.findByText('已停用 1 把密钥');
    await screen.findByText('9 次请求');
    press('撤销');
    if (conflict) {
      expect((await screen.findByRole('alertdialog')).textContent).toContain('没有撤销命令行密钥状态已变化，无法撤销');
      expect(screen.queryByText('已撤销')).toBeNull();
    } else {
      expect(await screen.findByText('已撤销')).toBeTruthy();
    }
    expect(isOn('命令行')).toBe(!conflict);
    expect(key.enabled).toBe(!conflict);
    expect(server.requests('POST /api/downstream-keys/batch').map(({ body }) => body)).toEqual([
      { ids: [3], action: 'disable' },
      { ids: [3], action: 'enable', expectedUpdatedAt: { 3: committed } },
    ]);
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
