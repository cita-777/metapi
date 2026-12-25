// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { chooseFromMenu, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, token } from '@/testing/records';
import type { ManagementToken } from './management/resourceQueries';
import './management/TokenEditor';
import TokensPage from './TokensPage';

setupPageTests();

const owner = (id: number, displayName: string) => account({ id, displayName, credentialMode: 'session' });

function serve(tokens: ManagementToken[], accounts = [owner(1, '主账号'), owner(2, '备用账号')]) {
  server.on({
    'GET /api/account-tokens': ({ query }: { query: URLSearchParams }) => {
      const id = Number(query.get('accountId'));
      return id ? tokens.filter((item) => item.accountId === id) : tokens;
    },
    'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00.000Z', accounts },
  });
}

const rows = async () => within(await screen.findByRole('list', { name: '令牌' })).getAllByRole('listitem');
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

  it('停用时带上读到的版本号；版本冲突时说明原因', async () => {
    serve([token({ id: 3, name: '工作', revision: 7 })]);
    server.on({ 'PUT /api/account-tokens/:id': reply(409, { message: '令牌已被修改' }) });
    renderPage(<TokensPage />);
    fireEvent.click(await screen.findByRole('switch', { name: '启用令牌 工作' }));
    expect((await screen.findByRole('alert')).textContent).toContain('令牌已被修改');
    expect(server.requests('PUT /api/account-tokens/:id')[0]!.body).toEqual({ enabled: false, expectedRevision: 7 });
  });

  it('同一个连接有多个令牌时，可以在菜单里换默认令牌', async () => {
    serve([
      token({ id: 1, name: '日常', isDefault: true }),
      token({ id: 2, name: '低价', revision: 4 }),
      token({ id: 3, name: '独立', accountId: 2 }),
    ]);
    server.on({ 'PUT /api/account-tokens/:id': { success: true } });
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
    const [request] = server.requests('PUT /api/account-tokens/:id');
    expect(request!.params).toEqual({ id: '2' });
    expect(request!.body).toEqual({ isDefault: true, expectedRevision: 4 });
  });

  it('复制令牌时读取完整内容', async () => {
    serve([token({ id: 1, name: '日常' })]);
    server.on({ 'GET /api/account-tokens/:id/value': { success: true, token: 'sk-full-value' } });
    renderPage(<TokensPage />);
    await rows();
    await chooseFromMenu('日常', '复制令牌');
    await waitFor(() => expect(copied()).toEqual(['sk-full-value']));
  });

  it('批量停用只发送选中的令牌', async () => {
    serve(many);
    server.on({ 'POST /api/account-tokens/batch': { success: true, successIds: [2, 3], failedItems: [] } });
    renderPage(<TokensPage />);
    await rows();
    fireEvent.click(screen.getByRole('button', { name: '批量选择' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: '选择 工作 2' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 工作 3' }));
    fireEvent.click(screen.getByRole('button', { name: '停用' }));
    expect(await screen.findByText('令牌已停用')).toBeTruthy();
    expect(server.requests('POST /api/account-tokens/batch')[0]!.body).toEqual({ ids: [2, 3], action: 'disable' });
  });

  it('批量删除要先确认，失败的一项写明原因', async () => {
    serve(many);
    server.on({
      'POST /api/account-tokens/batch': { success: true, successIds: [2], failedItems: [{ id: 3, message: '站点拒绝删除' }] },
    });
    renderPage(<TokensPage />);
    await rows();
    fireEvent.click(screen.getByRole('button', { name: '批量选择' }));
    fireEvent.click(await screen.findByRole('checkbox', { name: '选择 工作 2' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 工作 3' }));
    fireEvent.click(screen.getByRole('button', { name: '删除' }));
    expect(server.writes()).toEqual([]);
    fireEvent.click(await screen.findByRole('button', { name: '删除令牌' }));
    expect((await screen.findByRole('alert')).textContent).toContain('#3: 站点拒绝删除');
  });

  it('同步全部连接后写明新增和更新的数量', async () => {
    serve(many);
    server.on({
      'POST /api/account-tokens/sync-all': { success: true, created: 2, updated: 1, summary: { skipped: 3 } },
    });
    renderPage(<TokensPage />);
    await rows();
    fireEvent.click(screen.getByRole('button', { name: '同步上游令牌' }));
    expect(await screen.findByText('令牌同步已完成，新增 2 个，更新 1 个，跳过 3 个连接')).toBeTruthy();
  });

  it('从连接跳来时只显示和同步这个连接，清除后看到全部', async () => {
    serve(many);
    server.on({ 'POST /api/account-tokens/sync/:id': { success: true, created: 0, updated: 0 } });
    const page = renderPage(<TokensPage />, { path: '/tokens?accountId=2' });
    expect(await rows()).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: '同步上游令牌' }));
    expect(await screen.findByText('令牌同步已完成')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/account-tokens/sync/2']);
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
