// @vitest-environment jsdom
import { listUsageLogs } from '@/demo/fixtures/usage';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ManagementAccount } from '../../../../../shared/managementResources';
import { chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { ConnectionEditor } from './ConnectionEditor';

setupPageTests();

const session = (value: Partial<ManagementAccount> = {}) =>
  account({ id: 7, identityRevision: 3, displayName: '示例账号', username: 'demo', credentialMode: 'session', ...value });
const saved = { id: 7, identityRevision: 3 };

async function open(value?: ManagementAccount) {
  server.on({ 'GET /api/sites': [site({ id: 1, name: '晨星' })], 'POST /api/trpc/usage.page': listUsageLogs([], {}) });
  const closed = vi.fn();
  renderPage(<ConnectionEditor value={value} onClose={closed} />);
  if (value && screen.getByRole('button', { name: '站点和凭据' }).getAttribute('aria-expanded') === 'false') press('站点和凭据');
  await screen.findByRole('combobox', { name: '所属站点' });
  await waitFor(() => expect(screen.queryByText('正在读取…')).toBeNull());
  return closed;
}
const fill = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));


it('新建直接提示缺少 ID 时保留凭据，填好 ID 即可重试', async () => {
  server.on({
    'POST /api/accounts': ({ body }: { body: { platformUserId?: number; accessToken: string } }) =>
      body.platformUserId === 42 && body.accessToken === 'session-value'
        ? { accountId: 7, identityRevision: 1, status: 'active', initialization: { status: 'completed' } }
        : reply(422, { code: 'needs-user-id', message: '需要用户 ID' }),
  });
  await open();
  press('站点级访问令牌');
  fill('站点级访问令牌', 'session-value');
  press('添加连接');
  expect((await screen.findByRole('alert')).textContent).toBe('这个站点还需要平台用户 ID，请填写后重试');
  fill(/^平台用户 ID/, '42');
  press('添加连接');
  expect(await screen.findByText('连接已添加')).toBeTruthy();
});

it('站点要求平台用户 ID 时，这一项出现在凭据下面，填好后可以继续', async () => {
  server.on({
    'POST /api/accounts': ({ body }: { body: { platformUserId?: number } }) =>
      body.platformUserId
        ? { accountId: 8, identityRevision: 1, status: 'active', initialization: { status: 'completed' } }
        : reply(422, { code: 'needs-user-id', message: '需要用户 ID' }),
  });
  const closed = await open();
  press('站点级访问令牌');
  expect(screen.queryByLabelText(/^平台用户 ID/)).toBeNull();
  fill('站点级访问令牌', 'session-value');
  press('添加连接');
  expect((await screen.findByRole('alert')).textContent).toBe('这个站点还需要平台用户 ID，请填写后重试');
  fill(/^平台用户 ID/, '42');
  press('添加连接');
  await waitFor(() => expect(closed).toHaveBeenCalledOnce());
  expect(server.requests('POST /api/accounts')[1]?.body).toMatchObject({ platformUserId: 42, credentialMode: 'session' });
});

describe('更新账号连接的凭据', () => {
  it('更换凭据时提示补填 ID，换绑不匹配时可在原处纠正', async () => {
    server.on({
      'POST /api/trpc/accounts.edit': ({ body }: { body: { accessToken?: string } }) => body.accessToken
        ? reply(422, { error: { data: { reason: 'needs-user-id' }, message: '需要用户 ID' } })
        : saved,
      'PUT /api/accounts/:id/session': ({ body }: { body: { platformUserId: number } }) => body.platformUserId === 42
        ? { accountId: 7, identityRevision: 4, status: 'active', initialization: { status: 'completed' } }
        : reply(422, { code: 'invalid-user-id', message: '用户 ID 不匹配' }),
    });
    await open(session());
    fill('站点级访问令牌', 'session-value');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toBe('这个站点还需要平台用户 ID，请填写后重试');
    fill(/^平台用户 ID/, '41');
    press('保存更改');
    expect(await screen.findByText('平台用户 ID 和凭据不匹配，请核对后重试')).toBeTruthy();
    fill(/^平台用户 ID/, '42');
    press('保存更改');
    expect(await screen.findByText('连接已保存')).toBeTruthy();
  });

  it('更换平台用户 ID 时连同新凭据一起重新绑定，其他设置先保存', async () => {
    server.on({
      'POST /api/trpc/accounts.edit': saved,
      'PUT /api/accounts/:id/session': { accountId: 7, identityRevision: 4, status: 'active', initialization: { status: 'completed' } },
    });
    const closed = await open(session({ platformUserId: 41 }));
    fill(/^平台用户 ID/, '42');
    fill('站点级访问令牌', 'session-value');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.writes()).toEqual(['POST /api/trpc/accounts.edit', 'PUT /api/accounts/7/session']);
    expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body).not.toHaveProperty('accessToken');
    expect(server.requests('PUT /api/accounts/:id/session')[0]?.body).toEqual({
      accessToken: 'session-value',
      platformUserId: 42,
      status: 'active',
      expectedIdentityRevision: 3,
    });
  });

  it('停用的连接在重新绑定时直接保持停用，无需再次保存', async () => {
    server.on({
      'POST /api/trpc/accounts.edit': saved,
      'PUT /api/accounts/:id/session': { accountId: 7, identityRevision: 4, status: 'disabled', initialization: { status: 'skipped' } },
    });
    const closed = await open(session({ status: 'disabled' }));
    fill(/^平台用户 ID/, '42');
    fill('站点级访问令牌', 'session-value');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.writes()).toEqual(['POST /api/trpc/accounts.edit', 'PUT /api/accounts/7/session']);
    expect(server.requests('PUT /api/accounts/:id/session')[0]?.body).toEqual({
      accessToken: 'session-value',
      platformUserId: 42,
      status: 'disabled',
      expectedIdentityRevision: 3,
    });
  });

  it('只改平台用户 ID、没有填凭据时说明要一起填，不发请求', async () => {
    await open(session({ platformUserId: 41 }));
    fill(/^平台用户 ID/, '42');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toBe('更换平台用户 ID 时，请同时填写新的凭据');
    expect(server.writes()).toEqual([]);
  });

  it('可以用账号密码重新登录原来的连接', async () => {
    server.on({ 'POST /api/trpc/accounts.login': { success: true, accountId: 7, identityRevision: 4, reusedAccount: true, tokenCount: 0, initialization: { status: 'completed' } } });
    const closed = await open(session({ status: 'expired' }));
    press('账号密码');
    expect(screen.getByLabelText<HTMLInputElement>('用户名').value).toBe('demo');
    fill('密码', 'test-password');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.writes()).toEqual(['POST /api/trpc/accounts.login']);
    expect(server.requests('POST /api/trpc/accounts.login')[0]?.body).toMatchObject({ accountId: 7, siteId: 1, username: 'demo' });
  });

  it('API Key 连接不能改用账号密码登录，也不显示改不了的平台用户 ID', async () => {
    await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    expect(screen.queryByRole('button', { name: '账号密码' })).toBeNull();
    expect(screen.queryByLabelText(/^平台用户 ID/)).toBeNull();
  });

  it('把访问令牌填进 API Key 时可以直接改用站点级访问令牌，不用重新粘贴', async () => {
    const accessToken = `nap_${'0'.repeat(43)}`;
    server.on({ 'POST /api/trpc/accounts.changeIdentity': { committed: true, resourceId: 7, revision: 4, quarantinedTokens: 0, disabledChannels: 0, detachedOAuthUnits: 0, coverage: 'pending' }, 'POST /api/trpc/accounts.refreshCoverage': { success: true, result: { status: 'success', accountId: 7 } }, 'POST /api/trpc/accounts.edit': saved });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    fill(/^API Key/, 'sk-regular');
    expect(screen.queryByText('这是站点级访问令牌，不是 API Key')).toBeNull();
    fill(/^API Key/, `sk-regular\n${accessToken}`);
    expect(screen.getByText('这里面有站点级访问令牌，请删掉它，另外单独添加')).toBeTruthy();
    expect(screen.queryByRole('button', { name: '改用站点级访问令牌' })).toBeNull();
    fill(/^API Key/, `${accessToken},`);
    expect(screen.getByText('这是站点级访问令牌，不是 API Key')).toBeTruthy();
    press('改用站点级访问令牌');
    expect((screen.getByLabelText('站点级访问令牌') as HTMLInputElement).value).toBe(accessToken);
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/account-verifications')).toHaveLength(0);
    expect(server.requests('POST /api/trpc/accounts.changeIdentity')[0]?.body).toMatchObject({ credentialMode: 'session', accessToken });
  });

  it('编辑连接更换 API Key 没通过验证时不提交保存，旧 Key 不变', async () => {
    server.on({
      'POST /api/account-verifications': { verified: false, reason: 'invalid-access-token' },
      'POST /api/trpc/accounts.edit': saved,
    });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    fill(/^API Key/, 'sk-bad');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toBe('访问令牌无效或已过期');
    expect(server.requests('POST /api/trpc/accounts.edit')).toHaveLength(0);
    expect(closed).not.toHaveBeenCalled();
  });

  it.each([
    'https://api.deepseek.com/v1', 'https://api.minimaxi.com', 'https://api.moonshot.ai',
  ])('已有连接 %s 更换 Key 时沿用原先跳过验证的默认值', async (url) => {
    const vendor = site({ id: 1, name: '自定站点', url, platform: 'openai' });
    server.on({
      'GET /api/sites': [vendor],
      'POST /api/trpc/accounts.edit': saved,
    });
    const closed = vi.fn();
    server.on({ 'POST /api/trpc/usage.page': listUsageLogs([], {}) });
    renderPage(
      <ConnectionEditor
        value={account({ id: 7, identityRevision: 3, displayName: '自定名称', site: vendor })}
        onClose={closed}
      />,
    );
    press('站点和凭据');
    await screen.findByRole('combobox', { name: '所属站点' });
    fill(/^API Key/, 'sk-preset-new');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.writes()).toEqual(['POST /api/trpc/accounts.edit']);
  });

  it.each<[string, () => void, Record<string, unknown>]>([
    ['没改代理时交给服务器沿用保存的代理', () => {}, {}],
    ['填了新代理时用新代理', () => fill(/^代理地址/, 'http://proxy.example.test:7890'), { proxyUrl: 'http://proxy.example.test:7890' }],
    ['清除代理时不再使用代理', () => fireEvent.click(screen.getByRole('switch', { name: '清除已配置的代理' })), { proxyUrl: null }],
  ])('更换 Key 前验证：%s', async (_, change, proxy) => {
    server.on({
      'POST /api/account-verifications': { verified: true, credentialMode: 'apikey', modelCount: 1 },
      'POST /api/trpc/accounts.edit': saved,
    });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key', hasProxy: true }));
    press('代理');
    change();
    fill(/^API Key/, 'sk-new');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/account-verifications')[0]?.body).toEqual({
      siteId: 1, accountId: 7, credentialMode: 'apikey', accessToken: 'sk-new', ...proxy,
    });
  });

  it('站点没有模型列表接口时，更换 Key 可以跳过验证直接保存', async () => {
    server.on({
      'POST /api/account-verifications': { verified: false, reason: 'invalid-access-token' },
      'POST /api/trpc/accounts.edit': saved,
    });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    expect(screen.queryByRole('switch', { name: /^跳过模型列表验证/ })).toBeNull();
    fill(/^API Key/, 'sk-new');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toContain('访问令牌无效或已过期');
    fireEvent.click(screen.getByRole('switch', { name: /^跳过模型列表验证/ }));
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/account-verifications')).toHaveLength(1);
    expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body).toMatchObject({ apiToken: 'sk-new' });
  });

  it('编辑 API Key 连接只改其他字段时不验证 Key', async () => {
    server.on({ 'POST /api/trpc/accounts.edit': saved });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    fill('连接名称', '新名称');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.writes()).toEqual(['POST /api/trpc/accounts.edit']);
  });

  it('所属站点末尾提供“其他站点”打开添加站点，不再显示右上角小按钮', async () => {
    server.on({ 'GET /api/sites': [site({ id: 1, name: '晨星' }), site({ id: 2, name: '远山' })] });
    const createSite = vi.fn();
    renderPage(<ConnectionEditor onClose={vi.fn()} onCreateSite={createSite} />);
    await screen.findByRole('combobox', { name: '所属站点' });
    expect(screen.queryByRole('button', { name: '添加站点' })).toBeNull();
    await chooseOption('所属站点', '其他站点');
    expect(createSite).toHaveBeenCalledOnce();
  });

  it('失效连接打开编辑框时聚焦 API Key，占位文字写“新的 API Key”', async () => {
    await open(account({ id: 7, identityRevision: 3, status: 'expired', displayName: '失效连接' }));
    const input = screen.getByLabelText<HTMLTextAreaElement>(/^API Key/);
    expect(input.placeholder).toBe('新的 API Key');
    expect(document.activeElement).toBe(input);
  });

  it('编辑默认以站点命名的连接时，抬头显示完整名称，只改备注保留原名', async () => {
    server.on({ 'POST /api/trpc/accounts.edit': saved });
    const closed = await open(
      account({ id: 7, identityRevision: 3, displayName: '晨星 #2', site: site({ id: 1, name: '晨星' }) }),
    );
    expect(screen.getByLabelText<HTMLInputElement>('连接名称').value).toBe('晨星 #2');
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    press('备注、排序和成本');
    fill('备注', '只改备注');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body).toMatchObject({ displayName: '晨星 #2', note: '只改备注' });
  });
});
