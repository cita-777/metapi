// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { chooseFromMenu, confirmWith, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, downstreamKey, route, site, token } from '@/testing/records';
import './management/KeyEditor';
import './management/KeyMetadata';
import './management/KeyStats';
import './management/KeyUsage';
import KeysPage from './KeysPage';

setupPageTests();

const cards = async () => within(await screen.findByRole('list', { name: '密钥' })).getAllByRole('listitem');

/** 在可以搜索的下拉框里输入名称，按 Enter 选中。 */
async function pick(label: string, name: string) {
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

  it('复制密钥时读取完整内容', async () => {
    server.on({
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
      'GET /api/downstream-keys/:id/value': { success: true, key: 'sk-full-value' },
    });
    renderPage(<KeysPage />);
    fireEvent.click(await screen.findByRole('button', { name: '复制密钥 命令行' }));
    await waitFor(() => expect(copied()).toEqual(['sk-full-value']));
    expect(await screen.findByText('密钥已复制')).toBeTruthy();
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
      'PUT /api/downstream-keys/:id': { success: true },
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?edit=3' });
    const editor = await screen.findByRole('dialog', { name: '编辑下游密钥' });
    // 已经不存在的路由和站点写编号，保留在密钥上。
    expect(await within(editor).findByRole('button', { name: '移除 #7' })).toBeTruthy();
    expect(within(editor).getByRole('spinbutton', { name: '#9 的权重倍数' })).toBeTruthy();
    fireEvent.change(within(editor).getByLabelText('额度上限（USD）'), { target: { value: '20' } });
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
      'PUT /api/downstream-keys/:id': { success: true },
    });
    renderPage(<KeysPage />, { path: '/downstream-keys?edit=3' });
    fireEvent.click(await screen.findByRole('button', { name: '路由与站点' }));
    await screen.findByRole('combobox', { name: '可用路由' });
    await pick('可用路由', '绘图');
    await pick('排除站点', '甲站');
    await pick('排除凭据', '备用 乙站');
    await pick('站点权重倍数', '乙站');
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
    await chooseFromMenu('命令行', '用量统计');
    const drawer = await screen.findByRole('dialog', { name: '命令行' });
    expect(await within(drawer).findByText('这段时间没有调用')).toBeTruthy();
    fireEvent.click(within(drawer).getByRole('button', { name: '7 天' }));
    expect(await within(drawer).findByText('75.0%')).toBeTruthy();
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
