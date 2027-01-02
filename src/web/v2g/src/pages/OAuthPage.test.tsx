// @vitest-environment jsdom
import { rebuilt } from '@/testing/routeRpc';
import { api } from '../../../api';
import { persistAuthSession } from '../../../authSession';
import { invalidateDomains } from '@/app/domainResources';
import { inTurn } from '@/components/shared/inTurn';
import { listUsageLogs } from '@/demo/fixtures/usage';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ManagementAccount } from '../../../../shared/managementResources';
import { chooseFromMenu, chooseOption, confirmWith, renderPage, reply, server, setupPageTests, type ServedRequest } from '@/testing/page';
import { account, accountBatch, site } from '@/testing/records';
import OAuthPage from './OAuthPage';
import * as cards from './management/OAuthCard';
// 页面按需加载这个抽屉，先加载好，测试不用等。
import './management/ConnectionEditor';

setupPageTests();

const PROVIDERS = {
  providers: [
    { provider: 'codex', label: 'Codex', platform: 'codex', enabled: true, requiresProjectId: false },
    { provider: 'claude', label: 'Claude', platform: 'claude', enabled: true, requiresProjectId: false },
    { provider: 'antigravity', label: 'Antigravity', platform: 'antigravity', enabled: false, requiresProjectId: false },
  ].map(row => ({ ...row, loginType: 'oauth', supportsDirectAccountRouting: true, supportsCloudValidation: false, supportsNativeProxy: true })),
  defaults: { systemProxyConfigured: true },
};
const subscription = (id: number, displayName: string, value: Partial<ManagementAccount> = {}) =>
  account({ id, identityRevision: 1, displayName, credentialMode: 'session', oauthProvider: 'codex', siteId: 5, ...value });
const connection = (accountId: number, value: object = {}) => ({
  accountId, identityRevision: 1, accountStatus: 'active', username: null,
  site: { id: 5, name: '订阅站', platform: 'codex', url: 'https://example.test', status: 'active' },
  quota: { status: 'unsupported', source: 'official', windows: { fiveHour: { supported: false }, sevenDay: { supported: false } } },
  modelSyncFailed: false, routeChannelCount: 0, hasProxy: false, useSystemProxy: false, routeUnit: null,
  siteId: 5,
  provider: 'codex',
  modelCount: 3,
  modelsPreview: [],
  status: 'healthy',
  ...value,
});
const UNIT = { kind: 'route_unit', id: 9, name: '主力组', strategy: 'round_robin', memberCount: 2 };
const sessionId = crypto.randomUUID();
const session = (value: object = {}) => ({
  provider: 'codex',
  sessionId,
  authorizationUrl: 'https://auth.example.test/login',
  instructions: { redirectUri: 'http://localhost:1455/callback', callbackPort: 1455, callbackPath: '/callback', manualCallbackDelayMs: 0, ...value },
});

let sites: ReturnType<typeof site>[];
let accounts: ManagementAccount[];
let connections: ReturnType<typeof connection>[];
beforeEach(() => {
  vi.spyOn(api, 'watchOAuthSession').mockImplementation(() => new Promise(() => {}));
  sites = [site({ id: 5, name: '订阅站', platform: 'codex', url: 'https://chatgpt.com/backend-api/codex' })];
  accounts = [subscription(1, '第一个'), subscription(2, '第二个')];
  connections = [connection(1), connection(2)];
});

function open(path = '/oauth') {
  server.on({
    'POST /api/trpc/usage.page': listUsageLogs([], {}),
    'GET /api/accounts': () => ({ generatedAt: '2026-01-01T00:00:00Z', accounts }),
    'GET /api/oauth/connections': ({ query }: { query: URLSearchParams }) => {
      const only = Number(query.get('accountId'));
      const siteId = Number(query.get('siteId'));
      const offset = Number(query.get('offset')) || 0;
      const scope = siteId ? connections.filter((row) => row.siteId === siteId) : connections;
      const items = only ? scope.filter((item) => item.accountId === only) : scope;
      return { items: items.slice(offset, offset + 100), total: scope.length, limit: 100, offset };
    },
    'GET /api/oauth/providers': PROVIDERS,
    'GET /api/sites': () => sites,
  });
  return renderPage(<OAuthPage />, { path });
}
const wall = () => screen.findByRole('list', { name: '订阅账号' });
const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const pick = (...names: string[]) => {
  press('批量选择');
  for (const name of names) fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));
};
const batch = (name: string) =>
  fireEvent.click(within(screen.getByRole('toolbar', { name: '批量操作' })).getByRole('button', { name }));
const selectionCleared = () =>
  waitFor(() => expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull());

// jsdom 用 setInterval 驱动动画帧，切换假时钟时不能把未执行的帧留给下一例。
const animationFrames = ['requestAnimationFrame', 'cancelAnimationFrame'] as const;

it('自动刷新只读订阅列表和账号快照，关闭后不再查询', async () => {
  open();
  await wall();
  await chooseOption('自动刷新', '每 5 秒刷新');
  const count = () => server.requests('GET /api/oauth/connections').length;
  const before = count();
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', ...animationFrames] });
  try {
    await chooseOption('自动刷新', '每 10 秒刷新');
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(count()).toBe(before + 1);
    await chooseOption('自动刷新', '不自动刷新');
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(count()).toBe(before + 1);
    expect(server.writes()).toEqual([]);
  } finally {
    vi.useRealTimers();
  }
});

describe('添加订阅账号', () => {
  it('授权前没有保存按钮；授权完成后启用新连接', async () => {
    server.on({
      'POST /api/oauth/providers/:provider/sessions': session(),
      'POST /api/oauth/sessions/:sessionId/callbacks': () => {
        accounts = [...accounts, subscription(3, '新账号', { status: 'disabled' })];
        const now = new Date().toISOString();
        return { provider: 'codex', sessionId, revision: 2, createdAt: now, updatedAt: now, expiresAt: now,
          status: 'success', accountId: 3, siteId: 5, identityRevision: 1 };
      },
      'POST /api/trpc/accounts.edit': { id: 3, identityRevision: 1 },
      'POST /api/trpc/accounts.refreshCoverage': { success: true, result: { accountId: 3, status: 'success', modelCount: 5 } },
    });
    open('/oauth?create=1&provider=codex');
    const editor = within(await screen.findByRole('dialog', { name: '添加订阅账号' }));
    expect(editor.queryByRole('button', { name: '添加连接' })).toBeNull();
    expect(editor.queryByRole('combobox', { name: '所属站点' })).toBeNull();
    expect(editor.queryByText('连接方式')).toBeNull();
    expect(editor.queryByText('站点级访问令牌')).toBeNull();
    expect(editor.queryByText('账号密码')).toBeNull();
    await waitFor(() =>
      expect(editor.getByRole('button', { name: 'Codex' }).getAttribute('aria-pressed')).toBe('true'),
    );
    fireEvent.click(editor.getByRole('button', { name: '开始 OAuth 授权' }));
    expect((await editor.findByText('打开授权页面')).getAttribute('href')).toBe('https://auth.example.test/login');
    expect(editor.queryByRole('button', { name: '添加连接' })).toBeNull();

    // 浏览器没有自动回到程序时，粘贴地址继续。
    fireEvent.click(editor.getByRole('button', { name: '没有自动完成？' }));
    const callback = 'http://localhost:1455/callback?code=demo&state=state-1';
    fireEvent.change(editor.getByLabelText(/^授权后的页面地址/), { target: { value: callback } });
    fireEvent.click(editor.getByRole('button', { name: '提交地址' }));
    expect(await editor.findByText('授权已完成，点“添加连接”启用')).toBeTruthy();
    expect(server.requests('POST /api/oauth/sessions/:sessionId/callbacks')[0]?.body).toEqual({ callbackUrl: callback });
    fireEvent.click(editor.getByRole('button', { name: '添加连接' }));
    await waitFor(() => expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body)
      .toMatchObject({ id: 3, expectedIdentityRevision: 1, status: 'active' }));
  });

  it('从其他设备访问时直接显示粘贴框；地址不对时写明原因', async () => {
    server.on({
      'POST /api/oauth/providers/:provider/sessions': session({ sshTunnelCommand: 'ssh -L 1455:127.0.0.1:1455 demo@host.example.test' }),
      'POST /api/oauth/sessions/:sessionId/callbacks': reply(400, { message: '地址里没有授权码' }),
    });
    open('/oauth?create=1&provider=codex');
    const editor = within(await screen.findByRole('dialog', { name: '添加订阅账号' }));
    await editor.findByRole('button', { name: 'Codex' });
    fireEvent.click(editor.getByRole('button', { name: '开始 OAuth 授权' }));
    expect(await editor.findByText(/^ssh -L 1455/)).toBeTruthy();
    fireEvent.change(editor.getByLabelText(/^授权后的页面地址/), { target: { value: 'http://localhost:1455/' } });
    fireEvent.click(editor.getByRole('button', { name: '提交地址' }));
    expect((await editor.findByRole('alert')).textContent).toBe('授权参数或回调地址无效');
  });

  it('使用系统代理时一起提交，不再填写代理地址', async () => {
    server.on({
      'POST /api/oauth/providers/:provider/sessions': session(),
    });
    open('/oauth?create=1&provider=codex');
    const editor = within(await screen.findByRole('dialog', { name: '添加订阅账号' }));
    await editor.findByRole('button', { name: 'Codex' });
    fireEvent.click(editor.getByRole('button', { name: '高级设置' }));
    fireEvent.click(await editor.findByRole('button', { name: /^代理/ }));
    fireEvent.click(await editor.findByRole('switch', { name: '使用系统代理' }));
    expect(editor.queryByLabelText(/^代理地址/)).toBeNull();
    fireEvent.click(editor.getByRole('button', { name: '开始 OAuth 授权' }));
    await editor.findByText('打开授权页面');
    expect(server.requests('POST /api/oauth/providers/:provider/sessions')[0]?.body).toMatchObject({ useSystemProxy: true });
  });

  it('未知提供商链接不会启动授权，也不默认替换成其他账号', async () => {
    open('/oauth?create=1&provider=removed');
    const editor = within(await screen.findByRole('dialog', { name: '添加订阅账号' }));
    await editor.findByRole('button', { name: 'Codex' });
    expect(editor.getByRole<HTMLButtonElement>('button', { name: '开始 OAuth 授权' }).disabled).toBe(true);
    expect(server.writes()).toEqual([]);
  });

  it('回调端口被占用的提供商不能开始授权', async () => {
    open('/oauth?create=1&provider=antigravity');
    const editor = within(await screen.findByRole('dialog', { name: '添加订阅账号' }));
    await editor.findByRole('button', { name: 'Codex' });
    expect(editor.queryByRole('button', { name: 'Antigravity' })).toBeNull();
    expect(editor.getByRole<HTMLButtonElement>('button', { name: '开始 OAuth 授权' }).disabled).toBe(true);
  });
});

describe('停用的授权站点', () => {
  it('授权站点的原文转发可开启和关闭，不启用站点或修改同名自建站', async () => {
    sites = [
      site({ id: 5, name: '订阅站', status: 'disabled', platform: 'codex', oauthProvider: 'codex' }),
      site({ id: 6, name: '订阅站', platform: 'codex', oauthProvider: null }),
      site({ id: 7, name: '谷歌', platform: 'antigravity', oauthProvider: 'antigravity' }),
    ];
    server.on({
      'PATCH /api/sites/:id': ({ body }: ServedRequest) => {
        const { preserveOriginalContent } = body as { preserveOriginalContent: boolean };
        sites = sites.map((row) => row.id === 5 ? { ...row, preserveOriginalContent } : row);
        return { status: 'disabled', id: 5 };
      },
    });
    open();
    fireEvent.click(await screen.findByRole('button', { name: '原文转发' }));
    await screen.findByRole('switch', { name: '谷歌' });
    for (const checked of [true, false]) {
      fireEvent.click(screen.getByRole('switch', { name: '订阅站' }));
      await waitFor(() => expect(screen.getByRole('switch', { name: '订阅站', checked })).toBeTruthy());
    }
    expect(server.writes()).toEqual(['PATCH /api/sites/5', 'PATCH /api/sites/5']);
    expect(server.requests('PATCH /api/sites/:id').map(({ body }) => body)).toEqual([
      { scope: 'oauth', preserveOriginalContent: true }, { scope: 'oauth', preserveOriginalContent: false },
    ]);
    expect(screen.getByRole('button', { name: '启用站点 订阅站' })).toBeTruthy();
  });

  it('没有订阅账号时也可启用登记的站点，不显示同名自建站和已启用站点', async () => {
    accounts = [];
    connections = [];
    sites = [
      site({ id: 5, name: '订阅站', status: 'disabled', platform: 'codex', oauthProvider: 'codex', accountCount: 0 }),
      site({ id: 6, name: '订阅站', status: 'disabled', platform: 'codex', oauthProvider: null }),
      site({ id: 7, name: '自建站', status: 'disabled', platform: 'antigravity' }),
      site({ id: 8, name: '活跃站', status: 'active', oauthProvider: 'claude' }),
    ];
    server.on({
      'PATCH /api/sites/:id': () => {
        sites = sites.map((row) => row.id === 5 ? { ...row, status: 'active' } : row);
        return { status: 'active', id: 5 };
      },
    });
    open();
    await screen.findByText('还没有订阅账号');
    expect(await screen.findAllByRole('button', { name: /^启用站点/ })).toHaveLength(1);
    press('启用站点 订阅站');
    await screen.findByText('启用站点不会更改账号开关。已停用的账号需单独启用。');
    expect(server.writes()).toEqual([]);
    press('确认启用');
    await waitFor(() => expect(screen.queryByRole('button', { name: /^启用站点/ })).toBeNull());
    expect(server.writes()).toEqual(['PATCH /api/sites/5']);
    const request = server.requests('PATCH /api/sites/:id')[0]!;
    expect(request.query.size).toBe(0);
    expect(request.body).toEqual({ scope: 'oauth', status: 'active' });
    expect(server.requests('GET /api/oauth/connections').length).toBeGreaterThan(1);
  });

  it('混合站点先说明整站影响，提交失败后仍能重试，账号开关保持不变', async () => {
    sites = [site({ id: 5, name: '共享站', platform: 'claude', oauthProvider: 'claude', status: 'disabled', accountCount: 2, oauthAccountCount: 1 })];
    accounts = [subscription(1, '订阅一', { status: 'disabled', oauthProvider: 'claude', site: sites[0]! }), account({ id: 2, siteId: 5, site: sites[0]! })];
    connections = [connection(1, { provider: 'claude' })];
    server.on({ 'PATCH /api/sites/:id': reply(409, { error: '站点配置已被修改，请刷新页面后重试' }) });
    open();
    await wall();
    press('启用站点 共享站');
    await screen.findByText('普通连接和订阅账号共用这个站点。启用整站不会更改账号开关，已停用的账号需单独启用。');
    press('确认启用');
    expect((await screen.findByRole('alert')).textContent).toContain('站点配置已被修改');
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '启用站点 共享站' }).disabled).toBe(false);
    expect(server.writes()).toEqual(['PATCH /api/sites/5']);
  });
});

describe('已有的订阅账号', () => {
  it('按旧链接的站点筛选订阅账号，清除后恢复全部', async () => {
    accounts = [subscription(1, '订阅一'), subscription(2, '订阅二', { siteId: 8, site: site({ id: 8, name: '另一站' }) })];
    connections = [connection(1), connection(2, { siteId: 8 })];
    const page = open('/oauth?siteId=8');
    await wall();
    expect(screen.getAllByRole('article')).toHaveLength(1);
    expect(screen.getByText('订阅二')).toBeTruthy();
    press('清除站点筛选');
    await waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(2));
    expect(page.address()).toBe('/oauth');
  });

  it('旧站点链接能找到原列表第 101 条订阅', async () => {
    accounts = Array.from({ length: 100 }, (_, i) => subscription(i + 1, `订阅 ${i + 1}`));
    accounts.push(subscription(101, '跨页订阅', { siteId: 9, site: site({ id: 9, name: '分页站' }) }));
    connections = [...accounts.slice(0, 100).map((row) => connection(row.id)), connection(101, { siteId: 9 })];
    open('/oauth?siteId=9');
    expect(await screen.findByText('跨页订阅')).toBeTruthy();
    expect(screen.queryByRole('button', { name: '下一批' })).toBeNull();
    expect(screen.getAllByRole('article')).toHaveLength(1);
  });

  it('全部账号翻到第二批后，选择站点和清除站点筛选都从第一批开始', async () => {
    const other = site({ id: 9, name: '分页站' });
    accounts = Array.from({ length: 106 }, (_, index) =>
      subscription(index + 1, `订阅 ${index + 1}`, index < 100 ? {} : { siteId: other.id, site: other }),
    );
    connections = accounts.map((row) => connection(row.id, { siteId: row.siteId }));
    const page = open();
    fireEvent.click(await screen.findByText('下一批'));
    await screen.findByText('订阅 101');
    press('筛选');
    const siteOptions = within(await screen.findByRole('group', { name: '站点' }));
    fireEvent.click(siteOptions.getByRole('button', { name: /^分页站/ }));
    await screen.findByText('订阅 106');
    expect(page.address()).toBe('/oauth?siteId=9');
    fireEvent.click(screen.getByRole('button', { name: '清除站点筛选', hidden: true }));
    await screen.findByText('订阅 1');
    expect(page.address()).toBe('/oauth');
    expect(server.requests('GET /api/oauth/connections').map(({ query }) => [query.get('siteId'), query.get('offset')]))
      .toEqual([[null, '0'], [null, '100'], ['9', '0'], [null, '0']]);
  });

  it('第二批无匹配项时，清除全部筛选也会回到第一批', async () => {
    accounts = Array.from({ length: 101 }, (_, index) =>
      subscription(index + 1, `订阅 ${index + 1}`, index === 0 ? { oauthProvider: 'claude' } : {}),
    );
    connections = accounts.map((row) => connection(row.id, { provider: row.oauthProvider }));
    const page = open('/oauth?type=claude');
    fireEvent.click(await screen.findByText('下一批'));
    fireEvent.click(await screen.findByRole('button', { name: '清除筛选' }));
    await screen.findByText('订阅 2');
    expect(page.address()).toBe('/oauth');
    expect(server.requests('GET /api/oauth/connections').at(-1)!.query.get('offset')).toBe('0');
  });

  it('删除站点末批的唯一订阅后回到上一批，保留站点筛选', async () => {
    accounts = Array.from({ length: 101 }, (_, i) => subscription(i + 1, `订阅 ${i + 1}`));
    accounts.push(subscription(102, '其他站点订阅', { siteId: 9 }));
    connections = accounts.map((row) => connection(row.id, { siteId: row.siteId }));
    server.on({
      'DELETE /api/oauth/connections/:id': () => {
        accounts = accounts.filter((row) => row.id !== 101);
        connections = connections.filter((row) => row.accountId !== 101);
        return new Response(null, { status: 204 });
      },
    });
    const page = open('/oauth?siteId=5');
    fireEvent.click(await screen.findByText('下一批'));
    await screen.findByText('订阅 101');
    await chooseFromMenu('订阅 101', '删除');
    await confirmWith('删除连接');
    expect(await screen.findByText('订阅 1')).toBeTruthy();
    expect(server.requests('DELETE /api/oauth/connections/:id')[0]).toMatchObject({
      params: { id: '101' }, body: { expectedIdentityRevision: 1 },
    });
    expect(page.address()).toBe('/oauth?siteId=5');
    expect(screen.queryByText('下一批')).toBeNull();
    expect(screen.queryByText('其他站点订阅')).toBeNull();
  });

  it('授权页不会打开普通连接编辑器', async () => {
    accounts.push(account({ id: 123, displayName: '普通账号' }));
    const page = open('/oauth?edit=123');
    await waitFor(() => expect(page.address()).toBe('/sites?connection=123'));
    expect(screen.queryByText('普通账号')).toBeNull();
    expect(screen.queryByRole('dialog', { name: '编辑连接' })).toBeNull();
  });

  it('首批列表外的订阅账号也能从地址直接打开', async () => {
    accounts.push(subscription(123, '另一批账号'));
    open('/oauth?edit=123');
    const dialog = within(await screen.findByRole('dialog', { name: '编辑连接' }));
    expect(dialog.getByLabelText<HTMLInputElement>('连接名称').value).toBe('另一批账号');
    expect(dialog.queryByRole('combobox', { name: '所属站点' })).toBeNull();
    expect(dialog.queryByText('连接方式')).toBeNull();
  });

  it('?focusAccountId= 打开编辑，关闭系统代理后只提交这一项', async () => {
    connections = [connection(1, { useSystemProxy: true }), connection(2)];
    server.on({
      'POST /api/trpc/accounts.edit': { id: 1, identityRevision: 1 },
      'POST /api/trpc/oauth.updateProxy': { accountId: 1, hasProxy: false, useSystemProxy: false, modelRefresh: { status: 'success' } },
    });
    const page = open('/oauth?focusAccountId=1');
    const editor = within(await screen.findByRole('dialog', { name: '编辑连接' }));
    fireEvent.click(editor.getByRole('button', { name: /^代理/ }));
    const proxy = await editor.findByRole('switch', { name: '使用系统代理', checked: true });
    fireEvent.click(proxy);
    fireEvent.click(editor.getByRole('button', { name: '保存更改' }));
    await waitFor(() => expect(page.address()).toBe('/oauth'));
    expect(server.requests('POST /api/trpc/oauth.updateProxy').map(({ body }) => body)).toEqual([{ accountId: 1, expectedIdentityRevision: 1, useSystemProxy: false }]);
  });

  it('模型没有读到的账号写明原因，并列入需要处理', async () => {
    accounts = Array.from({ length: 6 }, (_, index) => subscription(index + 1, `账号 ${index + 1}`));
    connections = accounts.map(({ id }) => connection(id, id === 4 ? { modelSyncFailed: true } : {}));
    open();
    await wall();
    fireEvent.click(screen.getByRole('button', { name: /^需要处理/ }));
    await waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(1));
    expect(screen.getByText('模型刷新失败')).toBeTruthy();
  });

  it('按提供商筛选，按邮箱和项目搜索', async () => {
    accounts = Array.from({ length: 6 }, (_, index) =>
      subscription(index + 1, `账号 ${index + 1}`, index === 5 ? { oauthProvider: 'claude' } : {}),
    );
    connections = accounts.map(({ id }) => connection(id, id === 2 ? { email: 'demo@mail.example.test', projectId: 'demo-project' } : {}));
    open();
    await wall();
    const search = screen.getByRole('searchbox', { name: '搜索订阅账号' });
    fireEvent.change(search, { target: { value: 'demo-project' } });
    await waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(1));
    expect(screen.getByRole('button', { name: /^账号 2/ })).toBeTruthy();
    fireEvent.change(search, { target: { value: '' } });
    press('筛选');
    fireEvent.click(within(await screen.findByRole('group', { name: '提供商' })).getByRole('button', { name: /^Claude/ }));
    await waitFor(() => expect(screen.getAllByRole('article')).toHaveLength(1));
    expect(screen.getByRole('button', { name: /^账号 6/ })).toBeTruthy();
  });
});

describe('删除订阅账号', () => {
  const endpoint = 'DELETE /api/oauth/connections/:id';
  const sent = () => server.requests(endpoint).map(({ params }) => Number(params.id));
  const remove = (id: number) => {
    accounts = accounts.filter((row) => row.id !== id);
    connections = connections.filter((row) => row.accountId !== id);
    return new Response(null, { status: 204 });
  };
  const limited = (seconds: string, error = '请求过于频繁，请稍后再试') => {
    const response = reply(429, { error });
    if (seconds) response.headers.set('Retry-After', seconds);
    return response;
  };
  const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
  async function confirmDelete(clock = false) {
    batch('删除');
    const dialog = within(await screen.findByRole('dialog', { name: /删除所选/ }));
    if (clock) vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', ...animationFrames] });
    fireEvent.click(dialog.getByRole('button', { name: '删除' }));
    if (clock) await advance(0);
  }
  async function start(handler: (id: number) => Response, clock = false) {
    server.on({ [endpoint]: ({ params }: ServedRequest) => handler(Number(params.id)) });
    open();
    await wall();
    pick(accounts[0]!.displayName);
    batch('全选本页');
    await confirmDelete(clock);
  }

  it('第 21 项限流后让出保存队列，等满指定时间，沿用原身份代次并继续后续项', async () => {
    // 保留整页的真实选择框，省去 22 张卡片各自的菜单、开关和额度展示。
    vi.spyOn(cards, 'OAuthCard').mockImplementation(({ slot }) => <>{slot.picker}</>);
    accounts = Array.from({ length: 22 }, (_, i) => subscription(i + 1, `订阅 ${i + 1}`, { identityRevision: i + 2 }));
    connections = accounts.map(({ id, identityRevision }) => connection(id, { identityRevision }));
    const ids = accounts.map(({ id }) => id);
    await start((id) => sent().length === 21 ? limited('60') : remove(id), true);
    expect(sent()).toEqual(ids.slice(0, 21));
    expect(screen.getByText(/20\/22.*60 秒后继续/)).toBeTruthy();
    const saved = vi.fn(async () => {});
    void inTurn(saved);
    await advance(59_999);
    expect(saved).toHaveBeenCalledOnce();
    expect(sent()).toHaveLength(21);
    await advance(1);
    expect(sent()).toEqual([...ids.slice(0, 21), 21, 22]);
    for (const { params, body } of server.requests(endpoint)) expect(body).toEqual({ expectedIdentityRevision: Number(params.id) + 1 });
    expect(screen.getByText('订阅账号已删除')).toBeTruthy();
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
  });

  it.each(['停止', '切换会话'])('限流等待期间%s，不再提交当前和后续账号', async (operation) => {
    accounts.push(subscription(3, '第三个'));
    connections.push(connection(3));
    await start((id) => id === 1 ? remove(id) : limited('5'), true);
    expect(screen.getByRole('button', { name: '停止' })).toBeTruthy();
    if (operation === '停止') press('停止');
    else {
      accounts = [subscription(4, '新会话账号')];
      connections = [connection(4)];
      act(() => persistAuthSession(undefined, 'next-test-session'));
    }
    await advance(0);
    // 中止回执触发提示关闭，Toast 在下一帧完成退场。
    await act(async () => { vi.advanceTimersToNextFrame(); });
    expect(screen.queryByRole('button', { name: '停止' })).toBeNull();
    expect(screen.queryByText('订阅账号已删除')).toBeNull();
    if (operation === '停止') {
      expect(screen.getByRole('toolbar').textContent).toContain('已选 2');
      expect(screen.queryByText('第一个')).toBeNull();
      expect(screen.getByRole('checkbox', { name: '选择 第二个', checked: true })).toBeTruthy();
      expect(screen.getByRole('checkbox', { name: '选择 第三个', checked: true })).toBeTruthy();
    } else {
      expect(screen.getByText('新会话账号')).toBeTruthy();
      expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    }
    await advance(60_000);
    expect(sent()).toEqual([1, 2]);
    expect(screen.queryByText('订阅账号已删除')).toBeNull();
  });

  it('等待时刷新到新身份，仍只提交原代次；冲突后不把选择转给新身份', async () => {
    await start(() => sent().length === 1 ? limited('5') : reply(409, { message: '连接身份已变更' }), true);
    accounts[0] = subscription(1, '换绑后', { identityRevision: 2 });
    connections[0] = connection(1, { identityRevision: 2 });
    act(() => invalidateDomains(['accounts', 'oauth']));
    await advance(0);
    expect(screen.getByText('换绑后')).toBeTruthy();
    await advance(5_000);
    expect(sent()).toEqual([1, 1]);
    expect(server.requests(endpoint).map(({ body }) => body)).toEqual([{ expectedIdentityRevision: 1 }, { expectedIdentityRevision: 1 }]);
    expect(screen.getByRole('checkbox', { name: '选择 换绑后', checked: false })).toBeTruthy();
    expect(screen.getByRole('checkbox', { name: '选择 第二个', checked: true })).toBeTruthy();
  });

  it.each([
    ['', undefined], ['1.5', undefined], ['0', undefined], ['61', undefined], ['1', '上游请求频繁'],
  ])('无有效写前限流回执时不重发（%s，%s）', async (seconds, error) => {
    await start(() => limited(seconds, error), true);
    await advance(120_000);
    expect(sent()).toEqual([1]);
    expect(screen.getByRole('toolbar').textContent).toContain('已选 2');
    expect(screen.getByRole('alert')).toBeTruthy();
  });

  it('重复限流时停止等待，保留当前和后续账号', async () => {
    await start(() => limited('1'), true);
    await advance(10_000);
    expect(sent()).toEqual([1, 1, 1]);
    expect(screen.getByRole('toolbar').textContent).toContain('已选 2');
    expect(screen.getByRole('alert').textContent).toContain('请求过于频繁');
  });

  const syncFailure = () => reply(500, { code: 'OAUTH_DELETED_ROUTE_REBUILD_FAILED', message: '路由重建失败' });
  it.each([
    [1, '断线', '未能确认操作结果'],
    [2, '断线', '未能确认操作结果'],
    [1, '已不存在', '提供方、连接或会话不存在或已过期'],
    [2, '重建失败', '请在「路由调度」核对合并路由'],
  ] as const)('第 %i 项%s，重新核对列表，只保留未提交项', async (lost, failure, reason) => {
    accounts.push(subscription(3, '第三个'));
    connections.push(connection(3));
    await start((id) => {
      const response = remove(id);
      if (id !== lost) return response;
      if (failure === '已不存在') return reply(404, { code: 'OAUTH_NOT_FOUND', message: reason });
      if (failure === '重建失败') return syncFailure();
      throw new TypeError('lost');
    });
    const alert = await screen.findByRole('alert');
    expect(screen.queryByText('订阅账号已删除')).toBeNull();
    for (const route of ['GET /api/accounts', 'GET /api/oauth/connections', 'GET /api/sites']) {
      expect(server.requests(route)).toHaveLength(2);
    }
    expect(alert.textContent).toContain(reason);
    await waitFor(() => expect(screen.getByRole('toolbar').textContent).toContain(`已选 ${3 - lost}`));
    expect(screen.queryByRole('button', { name: /^第一个/ })).toBeNull();
    expect(sent()).toEqual(lost === 1 ? [1] : [1, 2]);
    await confirmDelete();
    await selectionCleared();
    expect(sent()).toEqual([1, 2, 3]);
  });

  it.each([
    ['zh', '更多操作 第一个', '删除', '删除连接', /连接已删除，路由重建失败.*核对合并路由.*确认不再需要的来源.*刷新模型并重新生成/],
    ['en', 'More actions for 第一个', 'Delete', 'Delete connection', /Connection deleted.*Route rebuild failed.*check merged routes.*sources you no longer need.*Refresh models and regenerate/],
  ] as const)('卡片单删已提交但重建失败时，刷新列表并提示核对来源后再重建（%s）', async (language, menu, item, confirm, hint) => {
    localStorage.setItem('app_language', language);
    server.on({ [endpoint]: () => {
      remove(1);
      return syncFailure();
    } });
    open();
    fireEvent.click(await screen.findByRole('button', { name: menu }));
    fireEvent.click(await screen.findByRole('menuitem', { name: item }));
    await confirmWith(confirm);
    expect((await screen.findByRole('alert')).textContent).toMatch(hint);
    await waitFor(() => expect(screen.queryByRole('button', { name: /^第一个/ })).toBeNull());
    expect(sent()).toEqual([1]);
    expect(server.writes()).toHaveLength(1);
  });

  it.each([
    [409, '授权正在处理或身份已变更，请重新读取'],
    [500, '未能确认操作结果'],
  ] as const)('首项返回 %i 且仍在列表时保留所有选择，不重发也不继续', async (status, reason) => {
    await start(() => reply(status, { message: status === 409 ? reason : '服务异常' }));
    expect((await screen.findByRole('alert')).textContent).toContain(reason);
    expect(sent()).toEqual([1]);
    expect(screen.getByRole('toolbar').textContent).toContain('已选 2');
  });
});

describe('额度', () => {
  it('刷新失败时保留上次读到的剩余额度，同时显示时间和原因', async () => {
    const quota = {
      status: 'supported', source: 'official', lastSyncAt: '2026-03-18T01:00:00.000Z',
      windows: { fiveHour: { supported: true, remaining: 62 }, sevenDay: { supported: false } },
    };
    accounts = [subscription(1, '第一个', { modelCount: 0 })];
    const missing = { modelCount: 0, modelSyncFailed: true };
    connections = [connection(1, { ...missing, quota })];
    server.on({
      'POST /api/trpc/oauth.refreshQuota': () => {
        const failed = { ...quota, status: 'error' };
        connections = [connection(1, { ...missing, quota: failed })];
        return { success: false, refreshed: 0, failed: 1, items: [{ accountId: 1, success: false, error: '刷新 OAuth 额度失败', quota: failed }] };
      },
    });
    open();
    await wall();
    await chooseFromMenu('第一个', '刷新额度');
    expect(await screen.findByText(/上次读取于/)).toBeTruthy();
    expect(server.requests('GET /api/oauth/connections')).toHaveLength(2);
    const card = within(screen.getByRole('article'));
    expect(card.getByRole('img', { name: '5 小时额度剩余 62%' })).toBeTruthy();
    expect(card.getByText('额度查询失败')).toBeTruthy();
    expect(card.getByText('模型刷新失败')).toBeTruthy();
  });

  it('刷新一个账号失败时直接写原因', async () => {
    server.on({
      'POST /api/trpc/oauth.refreshQuota': {
        success: false, refreshed: 0, failed: 1, items: [{ accountId: 1, success: false, error: '授权已撤销' }],
      },
    });
    open();
    await wall();
    await chooseFromMenu('第一个', '刷新额度');
    expect((await screen.findByRole('alert')).textContent).toBe('授权已撤销');
  });

  const unavailable = 'Codex 用量接口暂时不可用（HTTP 503），请稍后重试';
  it.each([
    ['zh', '第二个', '刷新额度', '部分操作未完成', '授权已撤销', '授权已撤销'],
    ['zh', 'Second', '刷新额度', '部分操作未完成', unavailable, unavailable],
    ['en', 'Second', 'Refresh quota', "Some items weren't completed", unavailable,
      'Codex usage is temporarily unavailable (HTTP 503). Try again later'],
  ])('批量刷新时写明失败的是哪个账号和原因（%s，%s）', async (language, name, button, title, error, reason) => {
    localStorage.setItem('app_language', language);
    accounts[1] = subscription(2, name);
    server.on({
      'POST /api/trpc/oauth.refreshQuota': {
        success: false, refreshed: 1, failed: 1,
        items: [{ accountId: 1, success: true }, { accountId: 2, success: false, error }],
      },
    });
    open();
    await screen.findByText(name);
    press(button);
    const alert = within(await screen.findByRole('alert'));
    expect(alert.getByText(title)).toBeTruthy();
    const failure = within(alert.getByRole('listitem'));
    expect(failure.getByText(name)).toBeTruthy();
    expect(failure.getByText(reason)).toBeTruthy();
    expect(server.requests('POST /api/trpc/oauth.refreshQuota')[0]?.body).toEqual({ accountIds: [1, 2] });
  });
});

it('批量停用成功后清空选择', async () => {
  server.on({ 'POST /api/trpc/accounts.batch': accountBatch([1, 2]) });
  open();
  await wall();
  pick('第一个', '第二个');
  batch('停用');
  await selectionCleared();
  expect(await screen.findByText('已停用 2 个订阅账号')).toBeTruthy();
  expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
  expect(server.requests('POST /api/trpc/accounts.batch').map(({ body }) => body)).toEqual([{ ids: [1, 2], action: 'disable' }]);
});

it('批量停用只保留未保存的订阅账号，重试时只提交这一条', async () => {
  server.on({
    'POST /api/trpc/accounts.batch': ({ body: { ids } }: { body: { ids: number[] } }) => {
      accounts[0] = { ...accounts[0]!, status: 'disabled' };
      return accountBatch(ids, ids.length > 1 ? { 2: '数据库正忙' } : {});
    },
  });
  open();
  await wall();
  pick('第一个', '第二个');
  batch('停用');
  expect((await screen.findByRole('alert')).textContent).toBe('1 个订阅账号没有停用第二个数据库正忙');
  expect(screen.getByRole('toolbar', { name: '批量操作' }).textContent).toContain('已选 1');
  expect(screen.getByRole('checkbox', { name: '选择 第二个' }).getAttribute('aria-checked')).toBe('true');
  batch('停用');
  await selectionCleared();
  expect(server.writes()).toEqual(['POST /api/trpc/accounts.batch', 'POST /api/trpc/accounts.batch']);
  expect(server.requests('POST /api/trpc/accounts.batch').map(({ body }) => body)).toEqual([
    { ids: [1, 2], action: 'disable' }, { ids: [2], action: 'disable' },
  ]);
});

it('英文界面批量启用时显示正在验证的账号和英文原因，只保留失败项选中', async () => {
  localStorage.setItem('app_language', 'en');
  accounts = ['First', 'Second'].map((name, index) => subscription(index + 1, name, { status: 'disabled' }));
  server.on({
    'POST /api/trpc/accounts.batch': accountBatch([1, 2], { 1: 'OAuth 授权或导入尚未完成，请稍后刷新连接列表再操作' }),
    'POST /api/trpc/routes.rebuild': rebuilt,
  });
  open();
  await screen.findByText('First');
  press('Select multiple');
  for (const name of ['First', 'Second']) fireEvent.click(screen.getByRole('checkbox', { name: `Select ${name}` }));
  fireEvent.click(await within(screen.getByRole('toolbar')).findByRole('button', { name: 'Enable' }));
  const alert = within(await screen.findByRole('alert'));
  expect(alert.getByText('1 subscription not enabled')).toBeTruthy();
  const failure = within(alert.getByRole('listitem'));
  expect(failure.getByText('First')).toBeTruthy();
  expect(failure.getByText('OAuth authorization or import is still in progress. Refresh the connection list and try again later')).toBeTruthy();
  expect(server.requests('POST /api/trpc/accounts.batch')[0]?.body).toEqual({ ids: [1, 2], action: 'enable' });
  expect(server.requests('POST /api/trpc/routes.rebuild')).toHaveLength(0);
  expect(screen.getByRole('checkbox', { name: 'Select First', checked: true })).toBeTruthy();
  expect(screen.getByRole('checkbox', { name: 'Select Second', checked: false })).toBeTruthy();
});

describe('路由单元', () => {
  it('把几个账号合并为一个路由单元', async () => {
    server.on({ 'POST /api/trpc/oauth.createUnit': { success: true, routeUnit: { ...UNIT, kind: undefined, siteId: 5, provider: 'codex', enabled: true } } });
    open();
    await wall();
    pick('第一个', '第二个');
    batch('合并为路由单元');
    const editor = within(await screen.findByRole('dialog', { name: '设置路由单元' }));
    fireEvent.change(editor.getByLabelText('路由单元名称'), { target: { value: '主力组' } });
    await chooseOption('使用顺序', '一直用同一个，不可用时再换');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '设置路由单元' })).toBeNull());
    expect(server.requests('POST /api/trpc/oauth.createUnit')[0]?.body).toEqual({
      accountIds: [1, 2], name: '主力组', strategy: 'stick_until_unavailable',
    });
  });

  it('卡片上写着所属的路由单元，点开可以改名或解除', async () => {
    connections = [connection(1, { routeUnit: UNIT }), connection(2, { routeUnit: UNIT })];
    server.on({
      'POST /api/trpc/oauth.updateUnit': { success: true, routeUnit: { ...UNIT, kind: undefined, siteId: 5, provider: 'codex', enabled: true } },
      'POST /api/trpc/oauth.deleteUnit': { success: true },
    });
    open();
    await wall();
    fireEvent.click(screen.getAllByRole('button', { name: '主力组' })[0]!);
    let editor = within(await screen.findByRole('dialog', { name: '编辑路由单元' }));
    fireEvent.change(editor.getByLabelText('路由单元名称'), { target: { value: '备用组' } });
    fireEvent.click(editor.getByRole('button', { name: '保存更改' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '编辑路由单元' })).toBeNull());
    expect(server.requests('POST /api/trpc/oauth.updateUnit')[0]).toMatchObject({
      body: { routeUnitId: 9, name: '备用组', strategy: 'round_robin' },
    });
    await chooseFromMenu('第二个', '编辑路由单元');
    editor = within(await screen.findByRole('dialog', { name: '编辑路由单元' }));
    fireEvent.click(editor.getByRole('button', { name: '解除路由单元' }));
    fireEvent.click(await screen.findByRole('button', { name: '确认解除' }));
    await waitFor(() => expect(server.writes()).toContain('POST /api/trpc/oauth.deleteUnit'));
  });
});

describe('导入凭据', () => {
  const openImport = async () => {
    open();
    await wall();
    press('导入凭据');
    return within(await screen.findByRole('dialog', { name: '导入 OAuth 凭据' }));
  };
  const file = (name: string, content: string) => new File([content], name, { type: 'application/json' });

  it('选中的几个文件和粘贴的内容一起导入，可以指定代理', async () => {
    server.on({ 'POST /api/trpc/oauth.import': { success: true, imported: 3, skipped: 0, failed: 0, items: [] } });
    const editor = await openImport();
    fireEvent.change(editor.getByLabelText('选择 JSON 文件', { selector: 'input' }), {
      target: { files: [file('a.json', '{"type":"codex","email":"a@mail.example.test"}'), file('b.json', '[{"type":"claude"}]')] },
    });
    expect(await editor.findByText('b.json')).toBeTruthy();
    fireEvent.change(editor.getByLabelText(/^凭据 JSON/), { target: { value: '{"type":"antigravity"}' } });
    fireEvent.click(editor.getByRole('button', { name: '代理' }));
    fireEvent.change(await editor.findByLabelText('代理地址'), { target: { value: 'http://proxy.example.test:7890' } });
    fireEvent.click(editor.getByRole('button', { name: '导入' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '导入 OAuth 凭据' })).toBeNull());
    expect(server.requests('POST /api/trpc/oauth.import')[0]?.body).toEqual({
      items: [{ type: 'codex', email: 'a@mail.example.test' }, { type: 'claude' }, { type: 'antigravity' }],
      proxyUrl: 'http://proxy.example.test:7890',
    });
  });

  it('文件内容不对时说明是哪个文件，不发请求；移除后可以继续', async () => {
    const editor = await openImport();
    fireEvent.change(editor.getByLabelText('选择 JSON 文件', { selector: 'input' }), { target: { files: [file('broken.json', '{')] } });
    await editor.findByText('broken.json');
    fireEvent.click(editor.getByRole('button', { name: '导入' }));
    expect((await editor.findByRole('alert')).textContent).toBe('broken.json 不是有效的 JSON');
    expect(server.writes()).toEqual([]);
    fireEvent.click(editor.getByRole('button', { name: '移除 broken.json' }));
    expect(editor.queryByText('broken.json')).toBeNull();
  });

  it('英文导入提示保留账号名，说明换新后凭据已保存且连接已停用', async () => {
    localStorage.setItem('app_language', 'en');
    server.on({
      'POST /api/trpc/oauth.import': {
        success: false, imported: 0, skipped: 0, failed: 1,
        items: [{
          name: 'sample@example.test', status: 'failed',
          message: 'Codex 模型目录返回异常（HTTP 503），请稍后重试。已保存换新后的凭据，连接已停用。请先刷新「OAuth 管理」的连接列表，核对当前账号和工作区。若身份匹配且连接仍停用，可按需在编辑页启用并保存。未读到模型时，在「模型」中点「重新读取」。已有连接无需重复添加',
        }],
      },
    });
    open();
    fireEvent.click(await screen.findByRole('button', { name: 'Import credentials' }));
    const editor = within(await screen.findByRole('dialog', { name: 'Import OAuth credentials' }));
    fireEvent.change(editor.getByLabelText(/^Credential JSON/), { target: { value: '{"type":"codex"}' } });
    fireEvent.click(editor.getByRole('button', { name: 'Import' }));
    const message = (await editor.findByRole('alert')).textContent;
    expect(message).toContain('sample@example.test: Codex model catalog request failed (HTTP 503)');
    expect(message).toContain('The refreshed credentials were saved and the connection was disabled');
    expect(message).toMatch(/verify the current account and workspace.*still disabled.*enable/);
  });

  it('部分凭据没有导入时保持打开并写明原因', async () => {
    server.on({
      'POST /api/trpc/oauth.import': {
        success: false, imported: 1, skipped: 0, failed: 1,
        items: [
          { name: 'a@mail.example.test', status: 'imported', accountId: 3 },
          { name: 'b@mail.example.test', status: 'failed', message: '授权已过期' },
        ],
      },
    });
    const editor = await openImport();
    fireEvent.change(editor.getByLabelText(/^凭据 JSON/), { target: { value: '[{"type":"codex"},{"type":"codex"}]' } });
    fireEvent.click(editor.getByRole('button', { name: '导入' }));
    expect((await editor.findByRole('alert')).textContent).toBe('部分操作未完成：b@mail.example.test: 授权已过期');
  });
});
