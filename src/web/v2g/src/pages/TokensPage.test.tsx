// @vitest-environment jsdom
import { keyError, keyReceipt } from '@/testing/keyRpc';
import { subscribedId, taskReply, taskStream } from '../../../test-utils/taskEvents';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { invalidateDomains } from '@/app/domainResources';
import { inTurn } from '@/components/shared/inTurn';
import { chooseFromMenu, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { pause } from '@/testing/pause';
import { account, token } from '@/testing/records';
import type { ManagementToken } from './management/resourceQueries';
import './management/TokenEditor';
import TokensPage from './TokensPage';

setupPageTests();

const owner = (id: number, displayName: string) => account({ id, displayName, credentialMode: 'session' });

/** 会记住启停和删除的服务端。refused 里的令牌改不了，写着原因。 */
function serve(initial: ManagementToken[], refused: Record<number, string> = {}, writing?: Promise<void>) {
  let stored = initial;
  server.on({
    'GET /api/trpc/accountTokens.list': ({ query }: { query: URLSearchParams }) => {
      const id = Number(query.get('accountId'));
      return id ? stored.filter((item) => item.accountId === id) : stored;
    },
    'GET /api/accounts': {
      generatedAt: '2026-01-01T00:00:00.000Z',
      accounts: [owner(1, '主账号'), owner(2, '备用账号')],
    },
    'POST /api/trpc/accountTokens.batch': async ({ body }: { body: { targets: { id: number }[]; action: string } }) => {
      if (writing) await writing;
      const { targets, action } = body;
      const ids = targets.map(target => target.id);
      for (const target of targets) {
        const row = stored.find(item => item.id === target.id)!;
        expect(target).toEqual({ id: row.id, accountId: row.accountId, expectedRevision: row.revision, expectedIdentityRevision: row.account.identityRevision });
      }
      const failedItems = ids.flatMap((id) => (refused[id] ? [{ id, message: refused[id] }] : []));
      const successIds = ids.filter((id) => !refused[id]);
      stored = stored.flatMap((item) => {
        if (!successIds.includes(item.id)) return [item];
        return action === 'delete' ? [] : [{ ...item, enabled: action === 'enable', tokenGroup: '重新读到' }];
      });
      return keyReceipt(successIds, failedItems);
    },
  });
}

const rows = async () => within(await screen.findByRole('list', { name: '令牌' })).getAllByRole('listitem');
const power = (name: string) => screen.getByRole('switch', { name: `启用令牌 ${name}` });
const isOn = (name: string) => power(name).getAttribute('aria-checked') === 'true';
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const alertText = async () => (await screen.findByRole('alert')).textContent;
const pick = (...targets: string[]) => {
  press('批量选择');
  for (const name of targets) fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));
};
const toolbar = () => screen.getByRole('toolbar', { name: '批量操作' });
const batch = (name: string) => fireEvent.click(within(toolbar()).getByRole('button', { name }));
const batches = () => server.requests('POST /api/trpc/accountTokens.batch').map(({ body }) => {
  const { targets, action } = body as { targets: { id: number }[]; action: string };
  return { ids: targets.map(target => target.id), action };
});
const many = Array.from({ length: 6 }, (_, index) =>
  token({ id: index + 1, name: `工作 ${index + 1}`, accountId: index < 4 ? 1 : 2, tokenGroup: index === 0 ? 'vip' : null }));

describe('账号令牌', () => {
  it('令牌不完整时写明原因，并引导去补全', async () => {
    serve([token({ id: 1, name: '旧令牌', valueStatus: 'masked_pending' })]);
    renderPage(<TokensPage />);
    expect(await screen.findByText('站点只返回了带星号的令牌')).toBeTruthy();
    expect(screen.getByRole('button', { name: '补全令牌' })).toBeTruthy();
    expect(screen.queryByRole('switch')).toBeNull();
  });

  it('英文界面里，分组名和界面词条同名时也原样显示', async () => {
    localStorage.setItem('app_language', 'en');
    serve([token({ id: 1, name: '工作', tokenGroup: '默认' })]);
    renderPage(<TokensPage />);
    expect((await screen.findByTitle('Group 默认')).textContent).toBe('默认');
  });

  it('一拨就显示结果，没保存上的弹回来写明原因，重试成功后消失', async () => {
    serve([token({ id: 3, name: '工作' })], { 3: '令牌已被修改' });
    renderPage(<TokensPage />);
    await rows();
    fireEvent.click(power('工作'));
    expect(isOn('工作')).toBe(false);
    expect(await alertText()).toContain('没有停用：令牌已被修改');
    expect(isOn('工作')).toBe(true);
    const retry = await screen.findByRole('button', { name: '重试' });
    serve([token({ id: 3, name: '工作' })]);
    fireEvent.click(retry);
    expect(isOn('工作')).toBe(false);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(await screen.findByTitle('分组 重新读到')).toBeTruthy();
    expect(isOn('工作')).toBe(false);
    expect(batches()).toEqual([
      { ids: [3], action: 'disable' },
      { ids: [3], action: 'disable' },
    ]);
  });

  it.each([false, true])('单条停用和回读都失败时保留行内原因，只能重试读取（核对后仍启用 %s）', async (enabled) => {
    const row = token({ id: 3, name: '工作', revision: 4 });
    const other = token({ id: 4, name: '个人' });
    const read = 'GET /api/trpc/accountTokens.list';
    const write = 'POST /api/trpc/accountTokens.batch';
    const disable = (expectedRevision: number) => ({
      action: 'disable', targets: [{ id: 3, accountId: 1, expectedIdentityRevision: 1, expectedRevision }],
    });
    serve([row, other], { 3: '令牌已被修改' });
    renderPage(<TokensPage />);
    await rows();
    server.on({ [read]: keyError(502, '令牌列表读取失败', 'unavailable') });
    fireEvent.click(power('工作'));
    await screen.findByText('令牌列表读取失败');
    expect(server.requests(read)).toHaveLength(2);
    const line = within((await rows())[0]!);
    expect(line.getByRole('alert').textContent).toBe('没有停用：令牌已被修改');
    expect(line.queryByRole('button', { name: '重试' })).toBeNull();
    fireEvent.click(power('工作'));
    pick('工作');
    batch('停用');
    expect(isOn('工作')).toBe(true);

    serve([{ ...row, enabled, revision: 17, name: '工作已更新' }, other]);
    press('重试');
    await screen.findByText('工作已更新');
    expect(server.requests(read)).toHaveLength(3);
    expect(server.writes()).toEqual([write]);
    expect(server.requests(write)[0]?.body).toEqual(disable(4));
    expect(isOn('工作已更新')).toBe(enabled);
    if (enabled) {
      expect(line.getByRole('alert').textContent).toContain('没有停用：令牌已被修改');
      fireEvent.click(line.getByRole('button', { name: '重试' }));
      await screen.findByTitle('分组 重新读到');
      expect(server.requests(write).map(item => item.body)).toEqual([disable(4), disable(17)]);
    }
    expect(screen.queryByRole('alert')).toBeNull();
    expect(isOn('工作已更新')).toBe(false);
  });

  it('在“已停用”里刚启用的留在原处，换了筛选才归位', async () => {
    serve(many.map((item) => (item.id === 5 ? { ...item, enabled: false } : item)));
    renderPage(<TokensPage />, { path: '/tokens?view=disabled' });
    expect(await rows()).toHaveLength(1);
    fireEvent.click(power('工作 5'));
    expect(await screen.findByTitle('分组 重新读到')).toBeTruthy();
    expect(await rows()).toHaveLength(1);
    expect(isOn('工作 5')).toBe(true);
    press(/^全部/);
    await waitFor(async () => expect(await rows()).toHaveLength(6));
  });

  it.each([false, true])('停用后读到新版本才允许再次启用（批量启用 %s）', async (bulk) => {
    const row = token({ id: 3, name: '工作', revision: 4 });
    const next = { ...row, enabled: false, revision: 17, tokenGroup: '已核对' };
    const other = token({ id: 4, name: '个人' });
    serve([row, other]);
    renderPage(<TokensPage />);
    await rows();
    const writing = pause();
    const reading = pause();
    const write = 'POST /api/trpc/accountTokens.batch';
    const read = 'GET /api/trpc/accountTokens.list';
    const enable = () => bulk ? batch('启用') : fireEvent.click(power('工作'));
    server.on({
      [write]: async () => { await writing.done; return keyReceipt([row.id]); },
      [read]: async () => { await reading.done; return [next, other]; },
    });
    try {
      fireEvent.click(power('工作'));
      await waitFor(() => expect(server.writes()).toEqual([write]));
      if (bulk) pick('工作');
      enable();
      writing.finish();
      await waitFor(() => expect(server.requests(read)).toHaveLength(2));
      expect(server.requests(write).map(item => item.body)).toEqual([
        { action: 'disable', targets: [{ id: 3, accountId: 1, expectedIdentityRevision: 1, expectedRevision: 4 }] },
      ]);
      enable();
      expect(isOn('工作')).toBe(false);
    } finally {
      writing.finish();
      reading.finish();
    }
    await screen.findByTitle('分组 已核对');
    expect(server.writes()).toEqual([write]);
    serve([next, other]);
    enable();
    await screen.findByTitle('分组 重新读到');
    expect(server.requests(write)[1]?.body).toEqual({
      action: 'enable', targets: [{ id: 3, accountId: 1, expectedIdentityRevision: 1, expectedRevision: 17 }],
    });
    expect(isOn('工作')).toBe(true);
  });

  it('批量启用结果未确认且回读失败，重试只核对列表，不提交反向操作', async () => {
    const row = token({ id: 3, name: '工作', enabled: false });
    const other = token({ id: 4, name: '个人' });
    serve([row, other]);
    renderPage(<TokensPage />);
    await rows();
    const writing = pause();
    server.on({
      'POST /api/trpc/accountTokens.batch': async () => {
        await writing.done;
        return { outcomes: [{ id: 3, status: 'unconfirmed', code: 'unconfirmed', message: '结果未确认' }] };
      },
      'GET /api/trpc/accountTokens.list': reply(502),
    });
    try {
      pick('工作');
      batch('启用');
      await waitFor(() => expect(batches()).toHaveLength(1));
      batch('停用');
    } finally {
      writing.finish();
    }
    await screen.findByRole('button', { name: '重试' });
    expect(toolbar().textContent).toContain('已选 1');
    fireEvent.click(power('工作'));
    serve([{ ...row, enabled: true, revision: 8, tokenGroup: '已核对' }, other]);
    press('重试');
    await screen.findByTitle('分组 已核对');
    expect(isOn('工作')).toBe(true);
    expect(batches()).toEqual([{ ids: [3], action: 'enable' }]);
  });

  it('排队时别人修改了令牌，不借用新版本覆盖这次修改', async () => {
    const row = token({ id: 3, name: '工作', revision: 4 });
    serve([row]);
    renderPage(<TokensPage />);
    await rows();
    const before = pause();
    void inTurn(() => before.done);
    try {
      fireEvent.click(power('工作'));
      server.on({
        'GET /api/trpc/accountTokens.list': [{ ...row, name: '他人修改', revision: 17 }],
        'POST /api/trpc/accountTokens.batch': keyReceipt([], [{ id: 3, message: '令牌已被修改' }]),
      });
      act(() => invalidateDomains(['tokens']));
      await screen.findByText('他人修改');
    } finally {
      before.finish();
    }
    expect(await alertText()).toContain('令牌已被修改');
    expect(server.requests('POST /api/trpc/accountTokens.batch').map(item => item.body)).toEqual([
      { action: 'disable', targets: [{ id: 3, accountId: 1, expectedIdentityRevision: 1, expectedRevision: 4 }] },
    ]);
  });

  it('批量停用复用同向在途请求，只补交其他令牌，失败项保持选中', async () => {
    const writing = pause();
    serve(many.slice(0, 2), { 1: '令牌已被修改' }, writing.done);
    renderPage(<TokensPage />);
    await rows();
    try {
      fireEvent.click(power('工作 1'));
      await waitFor(() => expect(batches()).toHaveLength(1));
      pick('工作 1', '工作 2');
      batch('停用');
    } finally {
      writing.finish();
    }
    expect(await alertText()).toContain('工作 1令牌已被修改');
    await screen.findByText('已停用 1 个令牌');
    expect(batches()).toEqual([{ ids: [1], action: 'disable' }, { ids: [2], action: 'disable' }]);
    expect(toolbar().textContent).toContain('已选 1');
  });

  it('同一个连接有多个令牌时，可以在菜单里换默认令牌', async () => {
    serve([
      token({ id: 1, name: '日常', isDefault: true }),
      token({ id: 2, name: '低价' }),
      token({ id: 3, name: '独立', accountId: 2 }),
    ]);
    server.on({ 'POST /api/trpc/accountTokens.setDefault': { committed: true, id: 2, accountId: 1 } });
    renderPage(<TokensPage />);
    await rows();
    // 只有一个令牌的连接不需要这一项。
    fireEvent.click(screen.getByRole('button', { name: '更多操作 独立' }));
    await screen.findByRole('menuitem', { name: '编辑' });
    expect(screen.queryByRole('menuitem', { name: '设为默认' })).toBeNull();
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    await chooseFromMenu('低价', '设为默认');
    expect(await screen.findByText('默认令牌已更换')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/trpc/accountTokens.setDefault']);
    expect(server.requests('POST /api/trpc/accountTokens.setDefault')[0]?.body).toEqual({ id: 2, accountId: 1, expectedRevision: 1, expectedIdentityRevision: 1 });
  });

  it('复制令牌时读取完整内容', async () => {
    serve([token({ id: 1, name: '日常' })]);
    server.on({ 'POST /api/trpc/accountTokens.readSecret': { id: 1, value: 'sk-full-value' } });
    renderPage(<TokensPage />);
    await rows();
    await chooseFromMenu('日常', '复制令牌');
    expect(await screen.findByText('令牌已复制')).toBeTruthy();
    expect(copied()).toEqual(['sk-full-value']);
  });

  it('批量停用只提交还在启用的令牌，成功后清空选择', async () => {
    serve(many.map((item) => (item.id === 4 ? { ...item, enabled: false } : item)));
    renderPage(<TokensPage />);
    await rows();
    pick('工作 2', '工作 3', '工作 4');
    batch('停用');
    expect(await screen.findByText('已停用 3 个令牌')).toBeTruthy();
    expect(['工作 1', '工作 2', '工作 3', '工作 4'].map(isOn)).toEqual([true, false, false, false]);
    expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    expect(batches()).toEqual([{ ids: [2, 3], action: 'disable' }]);
  });

  it('批量启用跳过不完整的令牌，写明原因并继续选着', async () => {
    serve([
      token({ id: 1, name: '旧令牌', enabled: false, valueStatus: 'masked_pending' }),
      token({ id: 2, name: '工作', enabled: false }),
    ]);
    renderPage(<TokensPage />);
    await rows();
    pick('旧令牌', '工作');
    batch('启用');
    expect(await alertText()).toBe('1 个令牌没有启用旧令牌站点只返回了带星号的令牌');
    expect(await screen.findByText('已启用 1 个令牌')).toBeTruthy();
    expect(batches()).toEqual([{ ids: [2], action: 'enable' }]);
    expect(screen.getByRole('checkbox', { name: '选择 旧令牌' }).getAttribute('aria-checked')).toBe('true');
    expect(toolbar().textContent).toContain('已选 1');
  });

  it('批量删除要先确认，没删掉的继续选着并写明原因', async () => {
    serve(many, { 3: '站点拒绝删除' });
    renderPage(<TokensPage />);
    await rows();
    pick('工作 2', '工作 3');
    batch('删除');
    const confirm = await screen.findByRole('button', { name: '删除令牌' });
    expect(server.writes()).toEqual([]);
    fireEvent.click(confirm);
    expect(await alertText()).toBe('部分操作未完成工作 3站点拒绝删除');
    await waitFor(async () => expect(await rows()).toHaveLength(5));
    expect(toolbar().textContent).toContain('已选 1');
    expect(screen.getByRole('checkbox', { name: '选择 工作 3' }).getAttribute('aria-checked')).toBe('true');
  });

  /** 同步全部是后台任务，结果写在任务里。 */
  const coverage = { refresh: [], rebuild: null };
  const serveSync = (results: object[]) =>
    server.on({
      'POST /api/trpc/accountTokens.syncAll': { taskId: 'sync-1', reused: false },
      'GET /api/trpc/tasks.watch': taskReply('sync-1', { result: { results, coverage } }),
    });

  it('同步全部连接后写明新增、更新和跳过的数量，不算没有令牌的 API Key 连接', async () => {
    serve(many);
    serveSync(
      [
        { accountId: 1, status: 'synced', created: 2, updated: 1, defaultTokenId: 1 },
        { accountId: 2, status: 'skipped', reason: 'site_disabled' },
        { accountId: 3, status: 'skipped', reason: 'apikey_connection' },
      ],
    );
    renderPage(<TokensPage />);
    await rows();
    press('同步上游令牌');
    expect(await screen.findByText('令牌同步已完成，新增 2 个，更新 1 个，跳过 1 个连接')).toBeTruthy();
    expect(server.requests('GET /api/trpc/tasks.watch').map(subscribedId)).toEqual(['sync-1']);
  });

  it('同步任务已不可查时只刷新列表核实，不重复提交', async () => {
    serve(many);
    server.on({
      'POST /api/trpc/accountTokens.syncAll': { taskId: 'sync-lost', reused: false },
      'GET /api/trpc/tasks.watch': taskStream('data: {"type":"not_found","taskId":"sync-lost"}\n\n'),
    });
    renderPage(<TokensPage />);
    await rows();
    press('同步上游令牌');
    const verify = await screen.findByRole('button', { name: '刷新核实' });
    expect(screen.getByText('暂时无法确认任务结果，请刷新核实，勿重复提交')).toBeTruthy();
    const reads = () => server.requests('GET /api/trpc/accountTokens.list').length;
    const before = reads();
    fireEvent.click(verify);
    await waitFor(() => expect(reads()).toBe(before + 1));
    expect(server.requests('GET /api/trpc/tasks.watch').map(subscribedId)).toEqual(['sync-lost']);
    expect(server.writes()).toEqual(['POST /api/trpc/accountTokens.syncAll']);
  });

  it('有连接没同步成时，写明是哪个连接、为什么', async () => {
    serve(many);
    serveSync(
      [
        { accountId: 1, status: 'synced', created: 1, updated: 0, defaultTokenId: 1 },
        { accountId: 2, status: 'failed', reason: 'upstream_failed' },
      ],
    );
    renderPage(<TokensPage />);
    await rows();
    press('同步上游令牌');
    expect(await alertText()).toBe('部分操作未完成备用账号请求上游失败');
  });

  it.each([true, false])('同步后说明暂缓导入的数量和补全办法（全部连接 %s）', async (all) => {
    serve(many);
    const result = { accountId: 1, status: 'synced', created: 0, updated: 1, defaultTokenId: null, deferred: 2 };
    if (all) serveSync([result]);
    else server.on({ 'POST /api/trpc/accountTokens.sync': { result, coverage } });
    renderPage(<TokensPage />, { path: all ? '/tokens' : '/tokens?accountId=1' });
    await rows();
    press('同步上游令牌');
    expect(await screen.findByText('令牌同步已完成，更新 1 个，暂缓导入 2 个，请先核对并补全令牌')).toBeTruthy();
  });

  it('只同步一个连接却被跳过时，说明原因，不说已完成', async () => {
    serve(many);
    server.on({
      'POST /api/trpc/accountTokens.sync': { result: { accountId: 2, status: 'skipped', reason: 'site_disabled' }, coverage: null },
    });
    renderPage(<TokensPage />, { path: '/tokens?accountId=2' });
    await rows();
    press('同步上游令牌');
    expect(await alertText()).toContain('站点已禁用');
    expect(screen.queryByText('令牌同步已完成')).toBeNull();
  });

  it('从连接跳来时只显示和同步这个连接，清除后看到全部', async () => {
    serve(many);
    server.on({ 'POST /api/trpc/accountTokens.sync': { result: { accountId: 2, status: 'synced', created: 0, updated: 0, defaultTokenId: null }, coverage } });
    const page = renderPage(<TokensPage />, { path: '/tokens?accountId=2' });
    expect(await rows()).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: '同步上游令牌' }));
    expect(await screen.findByText('令牌同步已完成')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/trpc/accountTokens.sync']);
    expect(server.requests('POST /api/trpc/accountTokens.sync')[0]?.body).toEqual({ accountId: 2, expectedIdentityRevision: 1 });
    fireEvent.click(await screen.findByRole('button', { name: '清除连接筛选' }));
    await waitFor(async () => expect(await rows()).toHaveLength(6));
    expect(page.address()).toBe('/tokens');
  });

  it('连接还没有令牌时说明是这个连接，并能回到全部令牌', async () => {
    serve([token({ id: 1, accountId: 1, name: '日常' })]);
    renderPage(<TokensPage />, { path: '/tokens?accountId=2' });
    expect(await screen.findByText('这个连接还没有令牌')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '查看全部令牌' }));
    expect(await rows()).toHaveLength(1);
  });

  it('按分组筛选', async () => {
    serve(many);
    renderPage(<TokensPage />);
    await rows();
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    const groups = await screen.findByRole('group', { name: '分组' });
    fireEvent.click(within(groups).getByRole('button', { name: 'vip' }));
    const [only, ...others] = await rows();
    expect(others).toEqual([]);
    expect(within(only!).getByText('工作 1')).toBeTruthy();
  });
});
