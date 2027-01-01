// @vitest-environment jsdom
import { listUsageLogs } from '@/demo/fixtures/usage';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { subscribeDomains } from '@/app/domainResources';
import { adminAccountSchemas } from '../../../../../shared/adminAccountSchemas.js';
import type { ManagementAccount } from '../../../../../shared/managementResources';
import { taskReply } from '../../../../test-utils/taskEvents';
import { chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { ConnectionEditor } from './ConnectionEditor';

setupPageTests();

const session = (value: Partial<ManagementAccount> = {}) =>
  account({ id: 7, identityRevision: 3, displayName: '示例账号', username: 'demo', credentialMode: 'session', ...value });
const saved = { id: 7, identityRevision: 3 };
const created = { accountId: 7, identityRevision: 1, status: 'active', initialization: { status: 'completed' } };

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

it.each([
  [{ status: 'skipped' }, '模型覆盖刷新失败，可稍后重新发现模型'],
  [{ status: 'failed', errorMessage: '模型读取超时' }, '模型读取超时'],
  [{ status: 'failed' }, '模型覆盖刷新失败，可稍后重新发现模型'],
] as const)('初始化报告模型失败时保留一次提示（%o）', async (row, warning) => {
  server.on({
    'POST /api/trpc/accounts.login': {
      success: true, accountId: 7, identityRevision: 4, reusedAccount: true, tokenCount: 0,
      initialization: { status: 'failed', failedSteps: ['models'] },
      coverageRefresh: { refresh: [{ accountId: 7, ...row }], rebuild: null },
    },
  });
  const closed = await open(session());
  press('账号密码');
  fill('密码', 'fixture, password;');
  press('保存更改');
  expect((await screen.findByRole('alert')).textContent).toBe(`部分操作未完成：${warning}`);
  expect(closed).not.toHaveBeenCalled();
  expect(server.requests('POST /api/trpc/accounts.login')[0]?.body).toMatchObject({ password: 'fixture, password;' });
});

it.each([
  ['恰好 120', '名'.repeat(117), '名'.repeat(117)],
  ['超过 120', '名'.repeat(118), '名'.repeat(117)],
  ['表情恰好放下', '名'.repeat(116) + '🚀尾', '名'.repeat(116) + '🚀'],
  ['截点在组合表情中间', '名'.repeat(116) + '👩‍💻', '名'.repeat(116)],
])('批量添加保留序号，保存和重新打开时名称一致（%s）', async (_, base, prefix) => {
  server.on({ 'POST /api/accounts': ({ body }: { body: { accessToken: string } }) =>
    ({ ...created, accountId: body.accessToken === 'example-a' ? 7 : 8 }) });
  const closed = vi.fn();
  const view = renderPage(<ConnectionEditor availableSites={[site()]} onClose={closed} />);
  fill(/^API Key/, 'example-a\nexample-b');
  press('高级设置');
  fill('连接名称', base);
  press('添加连接');
  await waitFor(() => expect(closed).toHaveBeenCalledOnce());
  const requests = server.requests('POST /api/accounts').map(({ body }) => adminAccountSchemas.createAccount.body.parse(body));
  expect(requests).toMatchObject([1, 2].map(n => ({ username: `${prefix} #${n}`, displayName: `${prefix} #${n}` })));
  view.unmount();
  await open(account({ id: 8, username: requests[1].username, displayName: requests[1].displayName }));
  expect(screen.getByLabelText<HTMLInputElement>('连接名称').value).toBe(prefix + ' #2');
});

it('默认名称保留两位序号，批量初始化提示保留完整的表情和序号', async () => {
  const base = '名'.repeat(19) + '🚀' + '甲'.repeat(94) + '🔥12尾';
  server.on({
    'POST /api/accounts': ({ body }: { body: { accessToken: string } }) => body.accessToken === 'example-b'
      ? { ...created, accountId: 8, initialization: { status: 'queued', taskId: 'init-8', reused: false } } : created,
    'GET /api/trpc/tasks.watch': taskReply('init-8', { result: {
      initialization: { status: 'failed', failedSteps: ['models'] },
      coverageRefresh: { refresh: [{ accountId: 8, status: 'skipped' }], rebuild: null },
    } }),
  });
  renderPage(<ConnectionEditor availableSites={[site({ name: base, accountCount: 9 })]} onClose={vi.fn()} />);
  fill(/^API Key/, 'example-a');
  press('高级设置');
  expect(screen.getByLabelText<HTMLInputElement>('连接名称').placeholder).toBe('名'.repeat(19) + '🚀' + '甲'.repeat(94) + '🔥1 #10');
  fill(/^API Key/, 'example-a\nexample-b');
  press('添加连接');
  expect((await screen.findByText(/初始化需要检查/)).textContent).toContain('🚀…🔥12 #2');
});

it.each<[string, string, boolean]>([
  ['尾部分隔符', 'example-key，', false],
  ['重复行并跳过模型验证', 'example-key\nexample-key', true],
])('新建只提交解析后的一把 Key（%s）', async (_, input, skip) => {
  server.on({ 'POST /api/accounts': created });
  const closed = await open();
  fill(/^API Key/, input);
  if (skip) {
    press('高级设置');
    fireEvent.click(screen.getByRole('switch', { name: /^跳过模型列表验证/ }));
  }
  press('添加连接');
  await waitFor(() => expect(closed).toHaveBeenCalledOnce());
  expect(server.requests('POST /api/accounts')).toMatchObject([
    { body: { accessToken: 'example-key', displayName: '晨星 #2', ...(skip && { skipModelFetch: true }) } },
  ]);
});

it.each([['new-api', '站点级访问令牌'], ['openrouter', '管理 Key']])('%s 的%s 保留内部空格和分隔符', async (platform, label) => {
  server.on({ 'POST /api/accounts': created });
  const closed = vi.fn();
  renderPage(<ConnectionEditor availableSites={[site({ platform })]} onClose={closed} />);
  press(label);
  fill(label, '  example=fixture; value=one,two  ');
  press('添加连接');
  await waitFor(() => expect(closed).toHaveBeenCalledOnce());
  expect(server.requests('POST /api/accounts')).toMatchObject([
    { body: { credentialMode: 'session', accessToken: 'example=fixture; value=one,two' } },
  ]);
});

it.each([false, true])('只填分隔符时不验证也不写入（编辑 %s）', async editing => {
  server.on({ 'POST /api/accounts': created, 'POST /api/trpc/accounts.edit': saved });
  await open(editing ? account({ id: 7 }) : undefined);
  fill(/^API Key/, '， ,\n;；');
  if (!editing) press('高级设置');
  fireEvent.click(screen.getByRole('switch', { name: /^跳过模型列表验证/ }));
  press(editing ? '保存更改' : '添加连接');
  expect((await screen.findByRole('alert')).textContent).toBe('请填写 API Key');
  expect(server.writes()).toEqual([]);
});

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
  it.each([false, true])('纠正平台用户 ID 时只重试未完成的换绑（另改名称 %s）', async (rename) => {
    const refresh = vi.fn();
    onTestFinished(subscribeDomains(['accounts'], refresh));
    server.on({
      'POST /api/trpc/accounts.edit': ({ body }: { body: { accessToken?: string } }) => body.accessToken
        ? reply(422, { error: { data: { reason: 'needs-user-id' }, message: '需要用户 ID' } })
        : { id: 7, identityRevision: 4 },
      'PUT /api/accounts/:id/session': ({ body }: { body: { platformUserId: number } }) => body.platformUserId === 42
        ? { accountId: 7, identityRevision: 5, status: 'active', initialization: { status: 'completed' } }
        : reply(422, { code: 'invalid-user-id', message: '用户 ID 不匹配' }),
    });
    await open(session());
    fill('站点级访问令牌', 'session-value');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toBe('这个站点还需要平台用户 ID，请填写后重试');
    expect(refresh).not.toHaveBeenCalled();
    fill('连接名称', '更新名称');
    fill(/^平台用户 ID/, '41');
    press('保存更改');
    expect(await screen.findByText('平台用户 ID 和凭据不匹配，请核对后重试')).toBeTruthy();
    expect(screen.queryByText(/连接已保存/)).toBeNull();
    expect(refresh).toHaveBeenCalledOnce();
    press('关闭编辑连接');
    fireEvent.click(await screen.findByRole('button', { name: '继续编辑' }));
    expect(screen.getByLabelText<HTMLInputElement>('站点级访问令牌').value).toBe('session-value');
    fill(/^平台用户 ID/, '42');
    if (rename) fill('连接名称', '新名称');
    press('保存更改');
    expect(await screen.findByText('连接已保存')).toBeTruthy();
    const edits = server.requests('POST /api/trpc/accounts.edit');
    expect(edits).toHaveLength(rename ? 3 : 2);
    if (rename) expect(edits.at(-1)?.body).toMatchObject({ displayName: '新名称' });
    const bindings = server.requests('PUT /api/accounts/:id/session');
    expect(bindings).toHaveLength(2);
    expect(bindings[1]?.body).toMatchObject({ platformUserId: 42, expectedIdentityRevision: 4 });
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

  it('改用 API Key 时拒绝多把不同的 Key，重复行只换绑一次', async () => {
    server.on({
      'POST /api/trpc/accounts.changeIdentity': {
        committed: true, resourceId: 7, revision: 4, quarantinedTokens: 0, disabledChannels: 0, detachedOAuthUnits: 0, coverage: 'pending',
      },
      'POST /api/trpc/accounts.edit': { id: 7, identityRevision: 4 },
      'POST /api/trpc/accounts.refreshCoverage': { success: true, result: { status: 'success', accountId: 7 } },
    });
    const closed = await open(session());
    press('API Key');
    fill(/^API Key/, 'example-a,example-b');
    press('保存更改');
    expect((await screen.findByRole('alert')).textContent).toContain('一个连接只能保存一个 API Key');
    expect(server.writes()).toEqual([]);
    fill(/^API Key/, 'example-a;\nexample-a');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/trpc/accounts.changeIdentity')).toMatchObject([
      { body: { credentialMode: 'apikey', accessToken: 'example-a' } },
    ]);
    expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body).not.toHaveProperty('apiToken');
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
    fill(/^API Key/, 'sk-new;\nsk-new');
    press('保存更改');
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('POST /api/account-verifications')[0]?.body).toEqual({
      siteId: 1, accountId: 7, credentialMode: 'apikey', accessToken: 'sk-new', ...proxy,
    });
    expect(server.requests('POST /api/trpc/accounts.edit')[0]?.body).toMatchObject({ apiToken: 'sk-new' });
  });

  it('站点没有模型列表接口时，更换 Key 可以跳过验证直接保存', async () => {
    server.on({
      'POST /api/account-verifications': { verified: false, reason: 'invalid-access-token' },
      'POST /api/trpc/accounts.edit': saved,
    });
    const closed = await open(account({ id: 7, identityRevision: 3, displayName: '示例 Key' }));
    expect(screen.queryByRole('switch', { name: /^跳过模型列表验证/ })).toBeNull();
    fill(/^API Key/, 'sk-new,');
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
