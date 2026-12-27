// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ManagementAccount, ManagementSite } from '../../../../shared/managementResources';
import { clearAuthSession } from '../../../authSession';
import { invalidateDomains } from '@/app/domainResources';
import { inTurn } from '@/components/shared/inTurn';
import { chooseFromMenu, chooseOption, confirmWith, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { pause } from '@/testing/pause';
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

/** 服务端保存着的站点和连接。 */
let stored: { sites: ManagementSite[]; accounts: ManagementAccount[] };
/** 会记住启停的接口。站点启停时，它的连接也一起改。 */
const switching = {
  'POST /api/sites/batch': ({ body: { ids, action } }: { body: { ids: number[]; action: string } }) => {
    const on = action === 'enable';
    const status = on ? 'active' : 'disabled';
    stored = {
      sites: stored.sites.map((item) => (ids.includes(item.id) ? { ...item, status } : item)),
      accounts: stored.accounts.map((item) =>
        ids.includes(item.siteId)
          ? { ...item, site: { ...item.site, status }, status: on && item.status !== 'disabled' ? item.status : status }
          : item,
      ),
    };
    return { success: true, successIds: ids, failedItems: [] };
  },
  'PUT /api/accounts/:id': ({ params, body }: { params: { id: string }; body: { status: string } }) => {
    const id = Number(params.id);
    stored.accounts = stored.accounts.map((item) => (item.id === id ? { ...item, ...body } : item));
    return { success: true, id, identityRevision: 1 };
  },
  'POST /api/routes/rebuild': { success: true },
};

function open(path = '/sites', { sites = SITES, accounts = ACCOUNTS, width }: { sites?: ManagementSite[]; accounts?: ManagementAccount[]; width?: number } = {}) {
  stored = { sites, accounts };
  server.on({
    'GET /api/stats/proxy-logs': { items: [] },
    'GET /api/sites': () => stored.sites,
    'GET /api/accounts': () => ({ generatedAt: '2026-01-01T00:00:00Z', accounts: stored.accounts }),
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
/** 卡片里一个连接的状态。 */
const line = (name: string) =>
  within(screen.getByRole('list', { name: '站点' }))
    .getByRole('button', { name: new RegExp(`^${name}，`) })
    .getAttribute('aria-label')!
    .replace(`${name}，`, '');
/** 启停保存好，并且重新读取过。 */
const reread = () => waitFor(() => expect(server.requests('GET /api/accounts').length).toBeGreaterThan(1));
const powered = (name: string) =>
  screen.getByRole('switch', { name: `启用站点 ${name}` }).getAttribute('aria-checked') === 'true';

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
    server.on({ 'GET /api/sites/checkin-presets': [], 'GET /api/sites/:id/disabled-models': { models: [] } });
    const page = open(path);
    const editor = await screen.findByRole('dialog', { name: title });
    expect(within(editor).getByLabelText<HTMLInputElement>(field).value).toBe(value);
    fireEvent.click(within(editor).getByRole('button', { name: '关闭' + title }));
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

it.each([
  ['远山', '编辑站点', '站点名称', '/logs?siteId=2'],
  ['远山账号', '编辑', '连接名称', '/logs?accountId=21'],
])('改过%s的名称后点最近调用，先确认再去对应日志', async (name, action, field, destination) => {
  const page = open();
  server.on({
    'GET /api/sites/checkin-presets': [],
    'GET /api/sites/:id/disabled-models': { models: [] },
    'GET /api/stats/proxy-logs': { items: [1, 2, 3, 4].map((id) => ({ id, status: 'success' })) },
  });
  await wall();
  await chooseFromMenu(name, action);
  const editor = within(await screen.findByRole('dialog'));
  const path = page.address();
  fireEvent.change(editor.getByLabelText(field), { target: { value: '新名称' } });
  fireEvent.click(await editor.findByRole('link', { name: '最近 4 次都成功了' }));
  expect(page.address()).toBe(path);
  await confirmWith('不保存');
  await waitFor(() => expect(page.address()).toBe(destination));
  expect(server.writes()).toEqual([]);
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

it('操作没做成时用提示说明原因，再做一次就换成新的结果', async () => {
  server.on({ 'POST /api/accounts/health/refresh': reply(500, { message: '检测超时' }) });
  open();
  await wall();
  await chooseFromMenu('远山账号', '检测状态');
  expect(await alertText()).toBe('检测超时');
  server.on({ 'POST /api/accounts/health/refresh': { success: true } });
  await chooseFromMenu('远山账号', '检测状态');
  expect(await screen.findByText('状态检测已完成')).toBeTruthy();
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
    expect(dialog.queryByRole('button', { name: /OAuth/ })).toBeNull();
    fireEvent.click(dialog.getByRole('button', { name: '关闭编辑连接' }));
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

  it('没成功的继续选着，并写明是哪一个、为什么', async () => {
    server.on({
      'POST /api/sites/batch': () => {
        switching['POST /api/sites/batch']({ body: { ids: [2], action: 'disable' } });
        return { success: true, successIds: [2], failedItems: [{ id: 6, message: '站点已被删除' }] };
      },
    });
    open();
    await wall();
    pick('远山', '云雀');
    batch('停用');
    expect(await alertText()).toBe('1 个站点没有停用云雀站点已被删除');
    await reread();
    expect(screen.getByRole('toolbar', { name: '批量操作' }).textContent).toContain('已选 1');
    expect(screen.getByRole('checkbox', { name: '选择 云雀' }).getAttribute('aria-checked')).toBe('true');
    expect([powered('远山'), powered('云雀')]).toEqual([false, true]);
  });

  it('已经是要的状态的不再保存，凭据失效的连接不能启用，跳过并说明', async () => {
    server.on(switching);
    open('/sites', { accounts: ACCOUNTS.map((item) => (item.id === 21 ? { ...item, status: 'disabled' } : item)) });
    await wall();
    pick('主力', '远山账号', '云雀账号');
    batch('启用');
    expect(await alertText()).toBe('1 个连接没有启用云雀账号凭据已失效，请先更新凭据');
    expect(await screen.findByText('已启用 2 个连接')).toBeTruthy();
    expect(server.writes()).toEqual(['PUT /api/accounts/21']);
  });

  it('停用以后可以撤销，原来单独停用的连接仍然停用', async () => {
    server.on(switching);
    open('/sites', { accounts: ACCOUNTS.map((item) => (item.id === 12 ? { ...item, status: 'disabled' } : item)) });
    await wall();
    pick('晨星');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    expect([line('主力'), line('备用')]).toEqual(['已停用', '已停用']);
    press('撤销');
    await waitFor(() =>
      expect(server.writes()).toEqual([
        'POST /api/sites/batch',
        'POST /api/sites/batch',
        'PUT /api/accounts/12',
        'POST /api/routes/rebuild',
      ]),
    );
    expect(await screen.findByText('已撤销')).toBeTruthy();
    expect([powered('晨星'), line('主力'), line('备用')]).toEqual([true, '可用', '已停用']);
    // 服务器上也回到了原来的样子。
    expect(stored.accounts.filter(({ siteId }) => siteId === 1).map(({ status }) => status)).toEqual(['active', 'disabled']);
  });

  it('撤销停用站点时恢复凭据失效的连接，并核对它的身份', async () => {
    server.on(switching);
    open();
    await wall();
    pick('云雀');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    await reread();
    expect(line('云雀账号')).toBe('已停用');
    press('撤销');
    expect(await screen.findByText('已撤销')).toBeTruthy();
    expect(server.requests('PUT /api/accounts/:id')).toMatchObject([
      { params: { id: '61' }, body: { status: 'expired', expectedIdentityRevision: 1 } },
    ]);
    expect(stored.accounts.find(({ id }) => id === 61)?.status).toBe('expired');
    await waitFor(() => expect(line('云雀账号')).toBe('凭据已失效'));
  });

  async function disableExpired() {
    server.on(switching);
    open();
    await wall();
    pick('云雀账号');
    batch('停用');
    await screen.findByText('已停用 1 个连接');
    expect(line('云雀账号')).toBe('已停用');
  }

  it('直接停用失效连接后能撤销到失效状态，普通启用仍被拦下', async () => {
    await disableExpired();
    press('撤销');
    expect(await screen.findByText('已撤销')).toBeTruthy();
    await waitFor(() => expect(line('云雀账号')).toBe('凭据已失效'));
    pick('云雀账号');
    batch('启用');
    expect((await screen.findByRole('alertdialog')).textContent).toContain('1 个连接没有启用云雀账号凭据已失效，请先更新凭据');
    expect(server.requests('PUT /api/accounts/:id')).toMatchObject([
      { params: { id: '61' }, body: { status: 'disabled' } },
      { params: { id: '61' }, body: { status: 'expired', expectedIdentityRevision: 1 } },
    ]);
  });

  it.each([{ identityRevision: 2 }, { status: 'active' }])('直接停用失效连接后读到新状态 %o，旧撤销跳过它', async (change) => {
    await disableExpired();
    stored.accounts = stored.accounts.map((row) => row.id === 61 ? { ...row, ...change, displayName: '新账号' } : row);
    act(() => invalidateDomains(['accounts']));
    await waitFor(() => expect(line('新账号')).toBe(change.status === 'active' ? '可用' : '已停用'));
    press('撤销');
    expect(await screen.findByText('状态已变化，未撤销')).toBeTruthy();
    expect(server.writes()).toEqual(['PUT /api/accounts/61']);
  });

  it('恢复失效状态还在排队时又启用了连接，旧撤销不写入', async () => {
    await disableExpired();
    const before = pause();
    void inTurn(() => before.done);
    try {
      press('撤销');
      await screen.findByText('正在撤销…');
      await chooseFromMenu('云雀账号', '启用');
    } finally {
      before.finish();
    }
    expect(await screen.findByText('状态已变化，未撤销')).toBeTruthy();
    await waitFor(() => expect(line('云雀账号')).toBe('可用'));
    expect(server.requests('PUT /api/accounts/:id').map(({ body }) => body)).toEqual([
      { status: 'disabled' }, { status: 'active' },
    ]);
  });

  it('撤销直接停用的失效连接失败时写明连接名和原因', async () => {
    await disableExpired();
    server.on({ 'PUT /api/accounts/:id': reply(409, { message: '连接身份已变化' }) });
    press('撤销');
    expect((await screen.findByRole('alertdialog')).textContent).toContain('没有撤销云雀账号连接身份已变化');
    expect(line('云雀账号')).toBe('已停用');
  });

  it.each([false, true])('站点停用后单独启用备用连接，撤销不再停用它，列表读回旧值为 %s', async (stale) => {
    server.on(switching);
    open('/sites', { accounts: ACCOUNTS.map((item) => (item.id === 12 ? { ...item, status: 'disabled' } : item)) });
    await wall();
    pick('晨星');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    await reread();
    const afterDisable = stored.accounts;
    if (stale) {
      // 即使重新读取暂时仍显示停用，也要记得这个连接刚单独保存过。
      server.on({ 'GET /api/accounts': () => ({
        generatedAt: '2026-01-01T00:00:00Z',
        accounts: stored.sites[0]?.status === 'disabled' ? afterDisable : stored.accounts,
      }) });
    }
    await chooseFromMenu('备用', '启用');
    await waitFor(() => expect(stored.accounts.find(({ id }) => id === 12)?.status).toBe('active'));
    await waitFor(() => expect(server.requests('GET /api/accounts').length).toBeGreaterThan(2));
    await waitFor(() => expect(line('备用')).toBe(stale ? '已停用' : '所属站点已停用'));
    press('撤销');
    expect(await screen.findByText('已撤销')).toBeTruthy();
    expect(server.requests('PUT /api/accounts/:id')).toMatchObject([
      { params: { id: '12' }, body: { status: 'active' } },
    ]);
    expect(stored.accounts.find(({ id }) => id === 12)?.status).toBe('active');
    expect(powered('晨星')).toBe(true);
  });

  it('撤销站点时恢复失效状态失败，指出连接名称和失败原因', async () => {
    server.on({ ...switching, 'PUT /api/accounts/:id': reply(409, { message: '连接身份已变化' }) });
    open();
    await wall();
    pick('云雀');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    press('撤销');
    expect((await screen.findByRole('alertdialog')).textContent).toContain('没有撤销云雀账号连接身份已变化');
    expect(screen.queryByText('已撤销')).toBeNull();
  });

  it('撤销时站点没有重新启用，不单独恢复失效连接', async () => {
    server.on(switching);
    open();
    await wall();
    pick('云雀');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    server.on({ 'POST /api/sites/batch': { success: true, successIds: [], failedItems: [{ id: 6, message: '站点已被删除' }] } });
    press('撤销');
    expect((await screen.findByRole('alertdialog')).textContent).toContain('没有撤销云雀站点已被删除');
    expect(server.requests('PUT /api/accounts/:id')).toHaveLength(0);
  });

  it.each([false, true])('站点重新启用再停用后，旧撤销跳过整站和连带连接，单选连接也改过为 %s', async (both) => {
    server.on(switching);
    const disabled = connection({ id: 62, siteId: 6, displayName: '旧连接', status: 'disabled' });
    open('/sites', { accounts: [...ACCOUNTS, disabled] });
    await wall();
    pick('云雀', '主力');
    batch('停用');
    await screen.findByText('已停用 1 个站点和 1 个连接');
    await reread();
    // 每次都等到保存完成，最后的开关值与批量停用刚结束时相同。
    for (const action of ['启用', '停用']) {
      fireEvent.click(screen.getByRole('switch', { name: '启用站点 云雀' }));
      if (both) await chooseFromMenu('主力', action);
      await act(() => inTurn(async () => {}));
    }
    expect([powered('云雀'), line('主力')]).toEqual([false, '已停用']);
    expect(server.requests('PUT /api/accounts/:id')).toHaveLength(both ? 3 : 1);
    expect(server.requests('POST /api/sites/batch').map(({ body }) => body)).toEqual([
      { ids: [6], action: 'disable' }, { ids: [6], action: 'enable' }, { ids: [6], action: 'disable' },
    ]);
    const before = server.writes().length;
    press('撤销');
    expect(await screen.findByText(both ? '状态已变化，未撤销' : '其余改动已撤销')).toBeTruthy();
    expect(server.writes().slice(before)).toEqual(both ? [] : ['PUT /api/accounts/11']);
    expect([powered('云雀'), line('云雀账号'), line('旧连接')]).toEqual([false, '已停用', '已停用']);
    expect(line('主力')).toBe(both ? '已停用' : '可用');
  });

  it('一起撤销站点和连接时又拨回了站点，只确认其余改动', async () => {
    server.on(switching);
    open();
    await wall();
    pick('远山', '主力');
    batch('停用');
    await screen.findByText('已停用 1 个站点和 1 个连接');
    await reread();
    const before = pause();
    void inTurn(() => before.done);
    press('撤销');
    fireEvent.click(screen.getByRole('switch', { name: '启用站点 远山' }));
    before.finish();
    expect(await screen.findByText('其余改动已撤销')).toBeTruthy();
    expect([powered('远山'), line('主力')]).toEqual([false, '可用']);
    expect(server.requests('POST /api/sites/batch')).toHaveLength(1);
    expect(screen.queryByText('已撤销')).toBeNull();
  });

  it('撤销站点还在排队时退出登录，关闭进度，不提示撤销成功', async () => {
    server.on(switching);
    open();
    await wall();
    pick('远山');
    batch('停用');
    await screen.findByText('已停用 1 个站点');
    const before = pause();
    void inTurn(() => before.done);
    press('撤销');
    await act(async () => {
      clearAuthSession();
      before.finish();
      await inTurn(async () => {});
    });
    await vi.waitFor(() => expect(screen.queryByText('正在撤销…')).toBeNull());
    expect(screen.queryByText('已撤销')).toBeNull();
    expect(server.writes()).toEqual(['POST /api/sites/batch']);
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
    expect(await alertText()).toBe('部分操作未完成云雀账号登录已过期');
    expect(server.writes()).toEqual(['POST /api/accounts/21/balance', 'POST /api/accounts/61/balance']);
  });

  it('检测很多连接时写明进行到第几个，可以中途停下', async () => {
    server.on({
      'POST /api/accounts/:id/coverage': ({ params }: { params: { id: string } }) =>
        params.id === '11' ? { success: true, result: { status: 'success', modelCount: 1 } } : new Promise(() => {}),
    });
    open();
    await wall();
    press('检测状态');
    expect(await screen.findByText('正在检测 2/4')).toBeTruthy();
    press('停止');
    expect(await screen.findByText('已停止，检测了 1 个')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/accounts/11/coverage', 'POST /api/accounts/12/coverage']);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '检测状态' }).disabled).toBe(false);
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

describe('启用和停用', () => {
  it('一拨就显示结果，没保存上的弹回来写明原因，重试成功后消失', async () => {
    let busy = true;
    server.on({
      'POST /api/sites/batch': (request: Parameters<(typeof switching)['POST /api/sites/batch']>[0]) =>
        busy ? reply(500, { message: '数据库忙' }) : switching['POST /api/sites/batch'](request),
    });
    open();
    await wall();
    fireEvent.click(screen.getByRole('switch', { name: '启用站点 远山' }));
    expect([powered('远山'), line('远山账号'), line('主力')]).toEqual([false, '已停用', '可用']);
    expect(await alertText()).toContain('没有停用：数据库忙');
    expect([powered('远山'), line('远山账号')]).toEqual([true, '可用']);
    busy = false;
    press('重试');
    expect(powered('远山')).toBe(false);
    expect(screen.queryByRole('alert')).toBeNull();
    await waitFor(() => expect(stored.sites.find(({ id }) => id === 2)?.status).toBe('disabled'));
    expect(powered('远山')).toBe(false);
  });

  it('连着拨几次只保存最后一次', async () => {
    const saved: unknown[] = [];
    let finish: () => void = () => {};
    server.on({
      'POST /api/sites/batch': async ({ body }: { body: { ids: number[] } }) => {
        saved.push(body);
        if (saved.length === 1) await new Promise<void>((resolve) => (finish = resolve));
        return { success: true, successIds: body.ids, failedItems: [] };
      },
      'POST /api/routes/rebuild': { success: true },
    });
    open();
    await wall();
    const press = (name: string) => fireEvent.click(screen.getByRole('switch', { name: `启用站点 ${name}` }));
    press('晨星');
    await waitFor(() => expect(saved).toHaveLength(1));
    for (let times = 0; times < 4; times += 1) press('远山');
    press('云雀');
    expect([powered('晨星'), powered('远山'), powered('云雀')]).toEqual([false, true, false]);
    finish();
    await waitFor(() => expect(saved).toHaveLength(2));
    // 远山拨了四次又回到原样，不用保存。
    expect(saved).toEqual([
      { ids: [1], action: 'disable' },
      { ids: [6], action: 'disable' },
    ]);
  });

  it('在筛选里停用一个连接，它留在原处，换筛选以后才归到别处', async () => {
    server.on(switching);
    open('/sites?view=attention');
    expect(await names()).toEqual(['晨星', '云雀']);
    await chooseFromMenu('备用', '停用');
    await waitFor(() => expect(line('备用')).toBe('已停用'));
    await reread();
    expect(await names()).toEqual(['晨星', '云雀']);
    expect(screen.getByRole('button', { name: /^需要处理/ }).textContent).toBe('需要处理1');
    press(/^全部/);
    await waitFor(async () => expect(await names()).toHaveLength(6));
    press(/^需要处理/);
    await waitFor(async () => expect(await names()).toEqual(['云雀']));
  });

  it('没有模型的连接启用成功后，紧接着的停用失败，仍会读取模型', async () => {
    const enabled = pause();
    const waiting = connection({ id: 13, siteId: 1, displayName: '新连接', status: 'disabled', modelCount: 0 });
    server.on({
      'PUT /api/accounts/:id': async (request: Parameters<(typeof switching)['PUT /api/accounts/:id']>[0]) => {
        if (request.body.status === 'disabled') return reply(500, { message: '数据库忙' });
        await enabled.done;
        return switching['PUT /api/accounts/:id'](request);
      },
      'POST /api/accounts/:id/coverage': () => {
        stored.accounts = [{ ...waiting, status: 'active', modelCount: 5 }];
        return { success: true, result: { status: 'success', modelCount: 5 } };
      },
    });
    open('/sites', { accounts: [waiting] });
    await wall();
    await chooseFromMenu('新连接', '启用');
    await vi.waitFor(() => expect(server.requests('PUT /api/accounts/:id')).toHaveLength(1));
    await chooseFromMenu('新连接', '停用');
    enabled.finish();
    expect(await alertText()).toContain('没有停用：数据库忙');
    expect(await screen.findByTitle('5 个模型')).toBeTruthy();
    expect(line('新连接')).toBe('可用');
    expect(server.writes()).toEqual(['PUT /api/accounts/13', 'PUT /api/accounts/13', 'POST /api/accounts/13/coverage']);
  });

  it('启用还没有模型的连接后接着读取，没读到就写在这一行，可以重试', async () => {
    const waiting = connection({ id: 13, siteId: 1, displayName: '新连接', status: 'disabled', modelCount: 0 });
    let result: object = { status: 'failed', errorMessage: '站点没有响应' };
    server.on({ ...switching, 'POST /api/accounts/:id/coverage': () => ({ success: true, result }) });
    open('/sites', { accounts: [...ACCOUNTS, waiting] });
    await wall();
    await chooseFromMenu('新连接', '启用');
    expect(await screen.findByText('正在读取模型')).toBeTruthy();
    expect(await alertText()).toContain('没有读到模型：站点没有响应');
    result = { status: 'success', modelCount: 5 };
    stored.accounts = stored.accounts.map((item) => (item.id === 13 ? { ...item, modelCount: 5 } : item));
    press('重试');
    expect(await screen.findByTitle('5 个模型')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(server.writes()).toEqual([
      'PUT /api/accounts/13',
      'POST /api/accounts/13/coverage',
      'POST /api/accounts/13/coverage',
    ]);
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
    fireEvent.click(within(editor).getByRole('button', { name: '关闭编辑连接' }));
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
    server.on(switching);
    open('/sites', { width: 390 });
    await wall();
    await chooseFromMenu('晨星', '停用');
    await waitFor(() => expect(line('主力')).toBe('已停用'));
    expect(server.requests('POST /api/sites/batch')[0]?.body).toEqual({ ids: [1], action: 'disable' });
    await reread();
    press('更多操作 晨星');
    expect(await screen.findByRole('menuitem', { name: '启用' })).toBeTruthy();
  });
});
