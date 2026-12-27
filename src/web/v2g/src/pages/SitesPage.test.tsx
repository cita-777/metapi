// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ManagementAccount, ManagementSite } from '../../../../shared/managementResources';
import { chooseFromMenu, chooseOption, confirmWith, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import SitesPage from './SitesPage';
// 页面按需加载这些抽屉，先加载好，测试不用等。
import './management/ConnectionEditor';
import './management/ModelTest';
import './management/SiteEditor';

setupPageTests();

const connection = (value: Partial<ManagementAccount>) =>
  account({ identityRevision: 1, displayName: `连接 ${value.id}`, ...value });
const loggedIn = {
  credentialMode: 'session',
  capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
} as const;

const SITES = [
  site({ id: 1, name: '晨星', totalBalance: 5 }),
  site({ id: 2, name: '远山', totalBalance: 80, platform: 'sub2api' }),
  site({ id: 3, name: '空站', accountCount: 0 }),
  site({ id: 4, name: '旧站', status: 'disabled', accountCount: 0 }),
  site({ id: 5, name: '订阅站', platform: 'codex', url: 'https://chatgpt.com/backend-api/codex', accountCount: 0 }),
  site({ id: 6, name: '云雀', totalBalance: 20 }),
  site({ id: 7, name: '松林', accountCount: 0 }),
];
const ACCOUNTS = [
  connection({ id: 11, siteId: 1, displayName: '主力', note: '月底到期' }),
  connection({
    id: 12,
    siteId: 1,
    displayName: '备用',
    runtimeHealth: { state: 'unhealthy', reason: '额度不足', checkedAt: null },
  }),
  connection({ id: 21, siteId: 2, displayName: '远山账号', balance: 80, ...loggedIn }),
  connection({ id: 61, siteId: 6, displayName: '云雀账号', status: 'expired', balance: 20, ...loggedIn }),
];

function open(path = '/sites', { sites = SITES, accounts = ACCOUNTS, width }: { sites?: ManagementSite[]; accounts?: ManagementAccount[]; width?: number } = {}) {
  server.on({
    'GET /api/sites': sites,
    'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00Z', accounts },
  });
  return renderPage(<SitesPage />, { path, width });
}
const wall = () => screen.findByRole('list', { name: '站点' });
const names = async () =>
  within(await wall())
    .getAllByRole('article')
    .map((card) => within(card).getByRole('switch').getAttribute('aria-label')!.replace('启用站点 ', ''));
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const pick = (...targets: string[]) => {
  press('批量选择');
  for (const name of targets) fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));
};
const batch = (name: string) =>
  fireEvent.click(within(screen.getByRole('toolbar', { name: '批量操作' })).getByRole('button', { name }));
const alertText = async () => (await screen.findByRole('alert')).textContent;

describe('查找站点', () => {
  it('没有连接的站点排在后面，搜索连接的名称和备注能找到它的站点', async () => {
    open();
    expect(await names()).toEqual(['晨星', '远山', '云雀', '空站', '旧站', '松林']);
    const search = screen.getByRole('searchbox', { name: '搜索站点' });
    fireEvent.change(search, { target: { value: '月底' } });
    await waitFor(async () => expect(await names()).toEqual(['晨星']));
    fireEvent.change(search, { target: { value: '远山账号' } });
    await waitFor(async () => expect(await names()).toEqual(['远山']));
  });

  it('按连接状态筛选时，卡片里只留下符合的连接；清除后恢复', async () => {
    open();
    await wall();
    press('筛选');
    fireEvent.click(within(await screen.findByRole('group', { name: '连接状态' })).getByRole('button', { name: /^异常/ }));
    await waitFor(async () => expect(await names()).toEqual(['晨星']));
    const linked = within(screen.getByRole('list', { name: '晨星 的连接' }));
    expect(linked.getByRole('button', { name: '备用，额度不足' })).toBeTruthy();
    expect(linked.queryByRole('button', { name: /^主力/ })).toBeNull();
    press('清除连接状态筛选');
    await waitFor(async () => expect(await names()).toHaveLength(6));
  });

  it('可以按平台筛选、按余额排序', async () => {
    open();
    await wall();
    press('筛选');
    fireEvent.click(within(await screen.findByRole('group', { name: '排序' })).getByRole('button', { name: '余额最多' }));
    await waitFor(async () => expect((await names()).slice(0, 3)).toEqual(['远山', '云雀', '晨星']));
    fireEvent.click(within(screen.getByRole('group', { name: '平台' })).getByRole('button', { name: /^Sub2API/ }));
    await waitFor(async () => expect(await names()).toEqual(['远山']));
  });

  it('?siteId= 只显示这个站点，清除后回到全部', async () => {
    const page = open('/sites?siteId=2');
    expect(await names()).toEqual(['远山']);
    press('清除站点筛选');
    await waitFor(async () => expect(await names()).toHaveLength(6));
    expect(page.address()).toBe('/sites');
  });
});

describe('从地址打开', () => {
  it.each([
    ['/sites?edit=2', '编辑站点', '站点名称', '远山'],
    ['/sites?focusSiteId=2', '编辑站点', '站点名称', '远山'],
    ['/sites?connection=21', '编辑连接', '连接名称', '远山账号'],
  ])('%s 打开“%s”，关闭后移除参数', async (path, title, field, value) => {
    server.on({ 'GET /api/sites/checkin-presets': [] });
    const page = open(path);
    const editor = await screen.findByRole('dialog', { name: title });
    expect(within(editor).getByLabelText<HTMLInputElement>(field).value).toBe(value);
    fireEvent.click(within(editor).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(page.address()).toBe('/sites'));
  });

  it('?connect=站点 打开添加连接并选好站点', async () => {
    open('/sites?connect=3');
    const editor = await screen.findByRole('dialog', { name: '添加连接' });
    expect(within(editor).getByRole('combobox', { name: '所属站点' }).textContent).toContain('空站');
  });

  it('只能授权的站点不出现在列表，旧添加地址改去授权页并带上提供商', async () => {
    const page = open('/sites?connect=5');
    await waitFor(() => expect(page.address()).toBe('/oauth?create=1&provider=codex'));
    expect(screen.queryByRole('dialog', { name: '添加连接' })).toBeNull();
    expect(screen.queryByText('订阅站')).toBeNull();
    expect(server.requests('GET /api/oauth/providers')).toHaveLength(0);
  });

  it('从旧地址打开订阅账号时直接跳转到授权管理', async () => {
    const page = open('/sites?connection=22', {
      accounts: [...ACCOUNTS, connection({ id: 22, siteId: 5, oauthProvider: 'codex' })],
    });
    await waitFor(() => expect(page.address()).toBe('/oauth?edit=22'));
    expect(screen.queryByRole('dialog', { name: '编辑连接' })).toBeNull();
  });
});

it('站点添加好后接着填写它的凭据', async () => {
  const page = open('/sites', { sites: [], accounts: [] });
  await screen.findByText('还没有站点');
  press('添加站点');
  fireEvent.change(await screen.findByLabelText(/^站点地址/), { target: { value: 'relay.example.test' } });
  server.on({
    'POST /api/sites': () => {
      server.on({ 'GET /api/sites': [site({ id: 9, name: 'relay.example.test', accountCount: 0 })] });
      return { success: true, id: 9 };
    },
  });
  fireEvent.click(within(screen.getByRole('dialog', { name: '添加站点' })).getByRole('button', { name: '添加站点' }));
  const editor = await screen.findByRole('dialog', { name: '添加连接' });
  expect(page.address()).toBe('/sites?connect=9');
  expect(screen.queryByText('站点已添加')).toBeNull();
  await waitFor(() =>
    expect(within(editor).getByRole('combobox', { name: '所属站点' }).textContent).toContain('relay.example.test'),
  );
});

it('从仪表盘引导进入添加站点和连接，成功后回到仪表盘', async () => {
  const page = open('/sites?create=1&from=dashboard', { sites: [], accounts: [] });
  fireEvent.change(await screen.findByLabelText(/^站点地址/), { target: { value: 'relay.example.test' } });
  server.on({
    'POST /api/sites': () => {
      server.on({ 'GET /api/sites': [site({ id: 9, name: 'relay.example.test', accountCount: 0 })] });
      return { success: true, id: 9 };
    },
    'POST /api/accounts': { success: true, id: 91, identityRevision: 1 },
  });
  fireEvent.click(within(screen.getByRole('dialog', { name: '添加站点' })).getByRole('button', { name: '添加站点' }));
  const editor = await screen.findByRole('dialog', { name: '添加连接' });
  expect(page.address()).toBe('/sites?connect=9&from=dashboard');
  fireEvent.change(within(editor).getByLabelText(/^API Key/), { target: { value: 'sk-first' } });
  fireEvent.click(within(editor).getByRole('button', { name: '添加连接' }));
  await waitFor(() => expect(page.address()).toBe('/'));
});

it('重复添加已存在的站点时，直接打开该站点的添加连接', async () => {
  server.on({
    'POST /api/sites': reply(409, { error: 'already exists', reason: 'duplicate', existingSiteId: 1 }),
  });
  const page = open();
  await wall();
  press('添加站点');
  fireEvent.change(await screen.findByLabelText(/^站点地址/), { target: { value: 'https://site-1.example.test' } });
  fireEvent.click(within(screen.getByRole('dialog', { name: '添加站点' })).getByRole('button', { name: '添加站点' }));
  const editor = await screen.findByRole('dialog', { name: '添加连接' });
  expect(page.address()).toBe('/sites?connect=1');
  await waitFor(() =>
    expect(within(editor).getByRole('combobox', { name: '所属站点' }).textContent).toContain('晨星'),
  );
});

it('打开编辑抽屉时清除页面顶部的操作错误横幅', async () => {
  server.on({
    'POST /api/accounts/health/refresh': reply(500, { message: '检测超时' }),
  });
  open();
  await wall();
  await chooseFromMenu('远山账号', '检测状态');
  expect(await alertText()).toBe('检测超时');
  await chooseFromMenu('远山账号', '编辑');
  await screen.findByRole('dialog', { name: '编辑连接' });
  expect(screen.queryByRole('alert')).toBeNull();
});

it('API Key 失效的连接卡片显示“更新凭据”，默认命名的连接在删除确认里使用同一个名字', async () => {
  open('/sites', {
    sites: [site({ id: 1, name: '晨星', accountCount: 2 })],
    accounts: [
      connection({
        id: 11,
        siteId: 1,
        displayName: '晨星 #2',
        modelCount: 0,
        runtimeHealth: { state: 'unhealthy', reason: '模型获取失败，API Key 已无效', checkedAt: null },
      }),
    ],
  });
  await wall();
  expect(screen.getByRole('button', { name: '更新凭据' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: '读取模型' })).toBeNull();
  await chooseFromMenu('晨星 #2', '删除');
  const confirm = await screen.findByRole('alertdialog');
  expect(confirm.textContent).toContain('删除 API Key #2？');
});

describe('普通接入和订阅授权分开管理', () => {
  const host = site({
    id: 8, name: 'Anthropic Claude OAuth', platform: 'claude', url: 'https://api.anthropic.com',
    oauthProvider: 'claude', accountCount: 2, oauthAccountCount: 1, connectionModes: ['apikey'],
  });
  const key = connection({ id: 81, siteId: host.id, displayName: '普通密钥', site: host });
  const subscription = connection({
    id: 82, siteId: host.id, displayName: '单独订阅', site: host, oauthProvider: 'claude', status: 'expired',
  });

  it('只有空的内置宿主时，可以从空列表添加普通 Claude API Key', async () => {
    const page = open('/sites', {
      sites: [SITES[4]!, { ...host, accountCount: 0, oauthAccountCount: 0 }], accounts: [],
    });
    await screen.findByText('还没有站点');
    press('添加连接');
    const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
    expect(page.address()).toBe('/sites?connect=any');
    expect(dialog.getByRole('combobox', { name: '所属站点' }).textContent).toContain('Anthropic Claude');
    expect(dialog.getByLabelText(/^API Key/)).toBeTruthy();
    expect(dialog.queryByText(/OAuth/)).toBeNull();
  });

  it('旧站点筛选链接定位到对应订阅站点', async () => {
    const page = open('/sites?siteId=8', { sites: [host], accounts: [subscription] });
    await waitFor(() => expect(page.address()).toBe('/oauth?siteId=8'));
    expect(screen.queryByText('单独订阅')).toBeNull();
  });

  it('没有普通连接的授权宿主不占站点数量，仍能直接为同址站点添加 API Key', async () => {
    const page = open('/sites?connect=8', {
      sites: [SITES[4]!, { ...host, accountCount: 1 }], accounts: [subscription],
    });
    const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
    expect(dialog.getByRole('combobox', { name: '所属站点' }).textContent).toContain('Anthropic Claude');
    expect(dialog.queryByText(/OAuth/)).toBeNull();
    expect(dialog.queryByRole('button', { name: '账号密码' })).toBeNull();
    expect(dialog.queryByRole('button', { name: '站点级访问令牌' })).toBeNull();
    expect(page.address()).toBe('/sites?connect=8');
    fireEvent.click(dialog.getByRole('button', { name: '取消' }));
    await screen.findByText('还没有站点');
    expect(screen.queryByText('单独订阅')).toBeNull();
    expect(server.requests('GET /api/oauth/providers')).toHaveLength(0);
  });

  it('混合站点保留普通连接，不提供整站操作，批量全选只提交可见连接', async () => {
    server.on({
      'POST /api/sites/batch': { success: true, successIds: [1], failedItems: [] },
      'PUT /api/accounts/:id': { success: true, id: key.id, identityRevision: 2 },
    });
    open('/sites', { sites: [SITES[0]!, host], accounts: [ACCOUNTS[0]!, key, subscription] });
    await wall();
    expect(screen.getByText('共享站点，仅可单独管理连接')).toBeTruthy();
    expect(screen.queryByText(/单独订阅|OAuth/)).toBeNull();
    fireEvent.click(screen.getByRole('switch', { name: '启用站点 Anthropic Claude' }));
    expect(server.writes()).toHaveLength(0);
    fireEvent.click(screen.getByRole('button', { name: /^普通密钥，/ }));
    const dialog = within(await screen.findByRole('dialog', { name: '编辑连接' }));
    expect(dialog.queryByText(/OAuth/)).toBeNull();
    fireEvent.click(dialog.getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    pick('晨星');
    expect(screen.queryByRole('checkbox', { name: '选择 Anthropic Claude' })).toBeNull();
    expect(screen.getByRole('checkbox', { name: '选择 普通密钥' })).toBeTruthy();
    batch('全选本页');
    batch('停用');
    await waitFor(() => expect(server.writes()).toEqual(['POST /api/sites/batch', 'PUT /api/accounts/81']));
    const request = server.requests('POST /api/sites/batch')[0]!;
    expect(request.body).toEqual({ ids: [1], action: 'disable' });
    expect(request.query.get('scope')).toBe('ordinary');
  });

  it('普通连接切换到 Key 站点后不带入其他站点的会话或账号密码', async () => {
    const other = site({ id: 9, name: '自建 Codex', platform: 'codex', connectionModes: ['apikey'] });
    open('/sites?connect=2', { sites: [SITES[1]!, other, SITES[4]!], accounts: [] });
    const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
    expect(dialog.queryByRole('button', { name: 'OAuth' })).toBeNull();
    fireEvent.click(dialog.getByRole('button', { name: '账号密码' }));
    expect(dialog.getByLabelText('邮箱')).toBeTruthy();
    fireEvent.click(dialog.getByRole('button', { name: '站点级访问令牌' }));
    fireEvent.change(dialog.getByLabelText('站点级访问令牌'), { target: { value: 'sample-session' } });
    await chooseOption('所属站点', '自建 Codex');
    const input = await dialog.findByLabelText<HTMLTextAreaElement>(/^API Key/);
    expect(input.value).toBe('');
    expect(dialog.queryByText('账号密码')).toBeNull();
    expect(dialog.queryByText('站点级访问令牌')).toBeNull();
    expect(server.requests('GET /api/oauth/providers')).toHaveLength(0);
  });

  it('站点仅允许一种面板凭据时直接显示对应输入框', async () => {
    open('/sites?connect=1', { sites: [{ ...SITES[0]!, connectionModes: ['session'] }], accounts: [] });
    const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
    expect(dialog.getByLabelText('站点级访问令牌')).toBeTruthy();
    expect(dialog.queryByLabelText(/^API Key/)).toBeNull();
  });

  it('服务端限制的连接方式优先于平台的默认选项', async () => {
    open('/sites?connect=1', { sites: [{ ...SITES[0]!, connectionModes: ['session', 'apikey'] }], accounts: [] });
    const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
    expect(dialog.getByRole('button', { name: '站点级访问令牌' })).toBeTruthy();
    expect(dialog.queryByRole('button', { name: '账号密码' })).toBeNull();
    expect(dialog.queryByRole('button', { name: 'OAuth' })).toBeNull();
    expect(server.requests('GET /api/oauth/providers')).toHaveLength(0);
  });
});

describe('批量操作', () => {
  it('站点和单独选的连接一起停用，全部成功后清空选择', async () => {
    server.on({
      'POST /api/sites/batch': { success: true, successIds: [2], failedItems: [] },
      'PUT /api/accounts/:id': { success: true, id: 11, identityRevision: 1 },
    });
    open();
    await wall();
    pick('远山', '主力');
    expect(screen.getByRole('toolbar', { name: '批量操作' }).textContent).toContain('已选 2');
    batch('停用');
    await waitFor(() => expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull());
    expect(server.requests('POST /api/sites/batch')[0]?.body).toEqual({ ids: [2], action: 'disable' });
    expect(server.requests('PUT /api/accounts/:id')[0]).toMatchObject({ params: { id: '11' }, body: { status: 'disabled' } });
  });

  it('有没成功的就保留选择，并写明是哪一个、为什么', async () => {
    server.on({
      'POST /api/sites/batch': { success: true, successIds: [2], failedItems: [{ id: 6, message: '站点已被删除' }] },
      'PUT /api/accounts/:id': reply(500, { message: '不应该请求' }),
    });
    open();
    await wall();
    pick('远山', '云雀');
    batch('启用');
    expect(await alertText()).toBe('部分操作未完成：云雀: 站点已被删除');
    expect(screen.getByRole('toolbar', { name: '批量操作' }).textContent).toContain('已选 2');
  });

  it('凭据失效的连接不能启用，跳过并说明', async () => {
    server.on({ 'PUT /api/accounts/:id': { success: true, id: 21, identityRevision: 1 } });
    open();
    await wall();
    pick('远山账号', '云雀账号');
    batch('启用');
    expect(await alertText()).toBe('部分操作未完成：云雀账号: 凭据已失效，请先更新凭据');
    expect(server.writes()).toEqual(['PUT /api/accounts/21']);
  });

  it('批量使用系统代理只作用于站点', async () => {
    server.on({ 'POST /api/sites/batch': { success: true, successIds: [1, 2], failedItems: [] } });
    open();
    await wall();
    pick('晨星', '远山');
    await chooseFromMenu('所选站点', '使用系统代理');
    await waitFor(() => expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull());
    expect(server.requests('POST /api/sites/batch')[0]?.body).toEqual({ ids: [1, 2], action: 'enableSystemProxy' });
  });

  it('批量刷新余额跳过没有余额的连接，失败的写明原因', async () => {
    server.on({
      'POST /api/accounts/:id/balance': ({ params }: { params: { id: string } }) =>
        params.id === '61' ? reply(400, { message: '登录已过期' }) : { success: true, balance: 90 },
    });
    open();
    await wall();
    pick('晨星', '远山', '云雀');
    batch('刷新余额');
    expect(await alertText()).toBe('部分操作未完成：云雀账号: 登录已过期');
    expect(server.writes()).toEqual(['POST /api/accounts/21/balance', 'POST /api/accounts/61/balance']);
  });

  it('删除前要确认', async () => {
    server.on({ 'POST /api/sites/batch': { success: true, successIds: [3], failedItems: [] } });
    open();
    await wall();
    pick('空站');
    batch('删除');
    expect(server.writes()).toEqual([]);
    fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: '删除' }));
    await waitFor(() => expect(server.requests('POST /api/sites/batch')[0]?.body).toEqual({ ids: [3], action: 'delete' }));
  });
});

describe('连接的更多操作', () => {
  it.each(['刷新余额', '检测状态'])('连接或站点设置变更时，%s提示重试而不显示成功', async (item) => {
    const message = '连接或站点设置已变更，请重新刷新';
    server.on({
      'POST /api/accounts/:id/balance': reply(409, { message }),
      'POST /api/accounts/health/refresh': {
        success: true, summary: { skipped: 1, success: 0, failed: 0 },
        results: [{ accountId: 21, status: 'skipped', state: 'unknown', reason: 'identity_changed', message }],
      },
    });
    open();
    await wall();
    await chooseFromMenu('远山账号', item);
    expect(await alertText()).toContain(message);
    expect(screen.queryByText(/余额已刷新|状态检测已完成/)).toBeNull();
  });

  it.each<[string, string, string, unknown, string]>([
    ['刷新余额', 'POST /api/accounts/:id/balance', 'POST /api/accounts/21/balance', { success: true }, '余额已刷新'],
    ['签到', 'POST /api/checkin/trigger/:id', 'POST /api/checkin/trigger/21', { success: true }, '签到已完成'],
    ['检测状态', 'POST /api/accounts/health/refresh', 'POST /api/accounts/health/refresh', { success: true }, '状态检测已完成'],
    ['停用', 'PUT /api/accounts/:id', 'PUT /api/accounts/21', { success: true, id: 21, identityRevision: 1 }, '连接已停用'],
    ['置顶', 'PUT /api/accounts/:id', 'PUT /api/accounts/21', { success: true, id: 21, identityRevision: 1 }, '已置顶'],
  ])('%s', async (item, route, write, response, message) => {
    server.on({ [route]: response });
    open();
    await wall();
    await chooseFromMenu('远山账号', item);
    expect(await screen.findByText(message)).toBeTruthy();
    expect(server.writes()).toEqual([write]);
  });

  it.each([
    ['签到', 'POST /api/checkin/trigger/:id', { success: false, message: '今天已经签到过' }, '今天已经签到过'],
    ['刷新余额', 'POST /api/accounts/:id/balance', reply(502, { message: '站点没有响应' }), '站点没有响应'],
    ['检测状态', 'POST /api/accounts/health/refresh', reply(500, { message: '检测超时' }), '检测超时'],
  ])('%s失败时直接写原因', async (item, route, response, message) => {
    server.on({ [route]: response });
    open();
    await wall();
    await chooseFromMenu('远山账号', item);
    expect(await alertText()).toBe(message);
  });

  it('API Key 连接没有令牌、余额和签到', async () => {
    open();
    await wall();
    press('更多操作 主力');
    await screen.findByRole('menuitem', { name: '查看模型' });
    for (const name of ['管理令牌', '刷新余额', '签到'])
      expect(screen.queryByRole('menuitem', { name })).toBeNull();
  });

  it('删除前要确认，令牌和编辑各去对应的地方', async () => {
    server.on({ 'DELETE /api/accounts/:id': { success: true } });
    const page = open();
    await wall();
    await chooseFromMenu('远山账号', '删除');
    expect(server.writes()).toEqual([]);
    await confirmWith('删除连接');
    await waitFor(() => expect(server.writes()).toEqual(['DELETE /api/accounts/21']));
    await chooseFromMenu('主力', '编辑');
    const editor = await screen.findByRole('dialog', { name: '编辑连接' });
    fireEvent.click(within(editor).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '编辑连接' })).toBeNull());
    await chooseFromMenu('远山账号', '管理令牌');
    await waitFor(() => expect(page.address()).toBe('/tokens?accountId=21'));
  });

  it('可以在整个站点禁用一个模型，其他禁用项保留', async () => {
    server.on({
      'GET /api/accounts/:id/models': {
        siteId: 1,
        siteName: '晨星',
        totalCount: 2,
        disabledCount: 1,
        models: [
          { name: 'model-a', latencyMs: 120, disabled: false, isManual: false },
          { name: 'model-b', latencyMs: null, disabled: true, isManual: false },
        ],
      },
      'GET /api/sites/:id/disabled-models': { siteId: 1, models: ['model-b', 'model-z'] },
      'PUT /api/sites/:id/disabled-models': { siteId: 1, models: [] },
      'POST /api/routes/rebuild': { success: true },
    });
    open();
    await wall();
    await chooseFromMenu('主力', '查看模型');
    fireEvent.click(await screen.findByRole('button', { name: '禁用 model-a' }));
    await screen.findByText('模型已在这个站点禁用');
    fireEvent.click(screen.getByRole('button', { name: '恢复 model-b' }));
    await screen.findByText('模型已恢复');
    expect(server.requests('PUT /api/sites/:id/disabled-models')[0]?.query.get('scope')).toBe('ordinary');
    expect(server.requests('PUT /api/sites/:id/disabled-models').map(({ body }) => body)).toEqual([
      { models: ['model-b', 'model-z', 'model-a'] },
      { models: ['model-z'] },
    ]);
    // 每次改动只重新生成一次路由，不重新读取模型。
    expect(server.writes()).toEqual([
      'PUT /api/sites/1/disabled-models',
      'POST /api/routes/rebuild',
      'PUT /api/sites/1/disabled-models',
      'POST /api/routes/rebuild',
    ]);
    expect(server.requests('POST /api/routes/rebuild')[0]?.body).toMatchObject({ refreshModels: false });
  });

  it('禁用的模型已保存但路由没有重新生成时写明原因', async () => {
    let disabled = false;
    server.on({
      'GET /api/accounts/:id/models': () => ({
        siteId: 1,
        models: [{ name: 'model-a', latencyMs: null, disabled, isManual: false }],
      }),
      'GET /api/sites/:id/disabled-models': { siteId: 1, models: [] },
      'PUT /api/sites/:id/disabled-models': () => {
        disabled = true;
        return { siteId: 1, models: ['model-a'] };
      },
      'POST /api/routes/rebuild': () => reply(500, { message: '数据库忙' }),
    });
    open();
    await wall();
    await chooseFromMenu('主力', '查看模型');
    fireEvent.click(await screen.findByRole('button', { name: '禁用 model-a' }));
    expect(await screen.findByText('禁用的模型已保存，但路由没有重新生成：数据库忙')).toBeTruthy();
    expect(screen.queryByText('模型已在这个站点禁用')).toBeNull();
    // 名单确实已经保存，列表要显示最新的状态。
    expect(await screen.findByRole('button', { name: '恢复 model-a' })).toBeTruthy();
  });
});

describe('站点的更多操作', () => {
  it('置顶、打开网页和签到页', async () => {
    const openWindow = vi.fn();
    vi.stubGlobal('open', openWindow);
    server.on({ 'PUT /api/sites/:id': { success: true, id: 1 } });
    open('/sites', {
      sites: [site({ id: 1, name: '晨星', externalCheckinUrl: 'https://checkin.example.test/' })],
    });
    await wall();
    await chooseFromMenu('晨星', '置顶');
    await screen.findByText('已置顶');
    expect(server.requests('PUT /api/sites/:id')[0]?.body).toEqual({ isPinned: true });
    expect(server.requests('PUT /api/sites/:id')[0]?.query.get('scope')).toBe('ordinary');
    await chooseFromMenu('晨星', '打开站点网页');
    await chooseFromMenu('晨星', '打开签到页');
    expect(openWindow.mock.calls.map(([url]) => url)).toEqual(['https://site-1.example.test', 'https://checkin.example.test/']);
  });

  const testModels = async () => {
    server.on({
      'GET /api/accounts/:id/models': {
        siteId: 1,
        models: ['model-a', 'model-b', 'embed-c'].map((name) => ({ name, latencyMs: null, disabled: false, isManual: false })),
      },
    });
    open();
    await wall();
    await chooseFromMenu('晨星', '测试模型');
    const panel = await screen.findByRole('dialog', { name: '测试模型' });
    await within(panel).findByRole('button', { name: '全部 3 个' });
    return within(panel);
  };

  it('测试全部模型：写明哪些没有响应，恢复后从禁用模型里移除', async () => {
    server.on({
      'POST /api/sites/:id/probe-now': {
        success: true,
        scope: 'all',
        details: [
          { modelName: 'model-a', status: 'supported', latencyMs: 300 },
          { modelName: 'model-b', status: 'unsupported', latencyMs: null, reason: '模型不存在' },
          { modelName: 'embed-c', status: 'skipped', latencyMs: null, reason: 'skipped non-conversation model probe' },
        ],
      },
      'GET /api/sites/:id/disabled-models': { siteId: 1, models: ['model-b'] },
      'PUT /api/sites/:id/disabled-models': { siteId: 1, models: [] },
      'POST /api/routes/rebuild': { success: true },
    });
    const panel = await testModels();
    fireEvent.click(panel.getByRole('button', { name: '全部 3 个' }));
    fireEvent.change(panel.getByLabelText(/^最大延迟/), { target: { value: '5000' } });
    fireEvent.click(panel.getByRole('button', { name: '开始测试' }));
    const results = within(await panel.findByRole('region', { name: '测试结果' }));
    expect(server.requests('POST /api/sites/:id/probe-now')[0]?.query.get('scope')).toBe('ordinary');
    expect(server.requests('POST /api/sites/:id/probe-now')[0]?.body).toEqual({
      scope: 'all',
      accountId: 11,
      latencyThresholdMs: 5000,
    });
    expect(results.getByRole('status').textContent).toBe('1 / 2 个可用');
    expect(results.getByText('模型不存在')).toBeTruthy();
    // 跳过的模型没有被禁用，不能说它没有响应。
    expect(results.getByText('不是对话模型，没有测试')).toBeTruthy();
    // 测试加入的禁用模型由服务端重新生成路由，这里不再重复。
    expect(server.requests('POST /api/routes/rebuild')).toHaveLength(0);
    fireEvent.click(results.getByRole('button', { name: '恢复 model-b' }));
    expect(await results.findByText('已恢复')).toBeTruthy();
    expect(server.requests('PUT /api/sites/:id/disabled-models')[0]?.body).toEqual({ models: [] });
    expect(server.requests('POST /api/routes/rebuild')).toHaveLength(1);
  });

  it('只测一个模型；服务器没法测试时写明原因', async () => {
    server.on({ 'POST /api/sites/:id/probe-now': { success: false, error: '该站点没有可用的活跃账号', details: [] } });
    const panel = await testModels();
    fireEvent.click(panel.getByRole('button', { name: '开始测试' }));
    expect((await panel.findByRole('alert')).textContent).toBe('该站点没有可用的活跃账号');
    expect(server.requests('POST /api/sites/:id/probe-now')[0]?.body).toEqual({
      scope: 'single',
      accountId: 11,
      modelName: 'model-a',
    });
  });

  it('手机上没有开关，停用放在菜单里', async () => {
    server.on({ 'POST /api/sites/batch': { success: true, successIds: [1], failedItems: [] } });
    open('/sites', { width: 390 });
    await wall();
    await chooseFromMenu('晨星', '停用');
    expect(await screen.findByText('站点已停用')).toBeTruthy();
    expect(server.requests('POST /api/sites/batch')[0]?.body).toEqual({ ids: [1], action: 'disable' });
  });
});
