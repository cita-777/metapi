// @vitest-environment jsdom
import { keyError } from '@/testing/keyRpc';
import { listUsageLogs } from '@/demo/fixtures/usage';
import { taskReply } from '../../../../test-utils/taskEvents';
import { z } from 'zod';
import { invalidateDomains } from '@/app/domainResources';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { chooseFromMenu, chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site, token } from '@/testing/records';
import { deferred } from '../../../../test-utils/deferred';
import SitesPage from '../SitesPage';
import TokensPage from '../TokensPage';
import './SiteEditor';
import './ConnectionEditor';
import './TokenEditor';

setupPageTests();

const gateway = site({ name: 'OpenRouter', platform: 'openrouter', connectionModes: ['apikey', 'session'] });
const notice = '保存后会在你的 OpenRouter 账号中新建一个模型 Key';

async function openSiteEditor() {
  server.on({ 'GET /api/sites': [], 'GET /api/accounts': { accounts: [] }, 'GET /api/checkin-presets': [] });
  renderPage(<SitesPage />, { path: '/sites?create=1' });
  await screen.findByRole('dialog', { name: '添加站点' });
  return screen.getByLabelText<HTMLInputElement>('站点地址');
}

async function chooseService(name: string, value = 'OpenRouter') {
  const service = screen.getByRole('combobox', { name });
  fireEvent.keyDown(service, { key: 'ArrowDown' });
  fireEvent.change(service, { target: { value } });
  const option = await screen.findByRole('option', { name: value });
  fireEvent.pointerDown(option, { pointerType: 'mouse' });
  fireEvent.click(option);
}

it('选择 OpenRouter 预设后自动填写完整地址', async () => {
  const url = await openSiteEditor();
  await chooseService('常用服务');
  expect(url.value).toBe('https://openrouter.ai/api/v1');
  expect(screen.getByLabelText<HTMLInputElement>('站点名称').value).toBe('OpenRouter');
});

it.each(['常用服务', '平台类型'])('通过%s切换到 OpenRouter 及其他平台都保留自定义地址', async (field) => {
  const url = await openSiteEditor();
  const custom = 'https://relay.example.test/api/v1';
  fireEvent.change(url, { target: { value: custom } });
  fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
  await chooseService(field);
  expect(url.value).toBe(custom);
  await chooseService('平台类型', 'New API');
  expect(url.value).toBe(custom);
});

it('切换平台可以替换预设地址，切离 OpenRouter 时清除自动填入的官方地址', async () => {
  const url = await openSiteEditor();
  await chooseService('常用服务', 'DeepSeek / OpenAI');
  fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
  await chooseService('平台类型');
  expect(url.value).toBe('https://openrouter.ai/api/v1');
  await chooseService('平台类型', 'New API');
  expect(url.value).toBe('');
  fireEvent.change(url, { target: { value: 'https://openrouter.ai/api/v1' } });
  await chooseService('平台类型');
  await chooseService('平台类型', 'New API');
  expect(url.value).toBe('https://openrouter.ai/api/v1');
});

it.each(['常用服务', '平台类型'])('通过%s选择 OpenRouter 后不提交上一平台的签到地址和预设', async (field) => {
  await openSiteEditor();
  server.on({
    'GET /api/checkin-presets': [{ id: 'example', label: '示例面板', platform: 'new-api', automationMode: 'automatic', rewardKind: 'balance' }],
    'POST /api/sites': ({ body }: { body: { externalCheckinUrl?: string; checkinPreset?: string } }) => {
      if (body.externalCheckinUrl || body.checkinPreset === 'example') return reply(400, { message: '签到配置无效' });
      server.on({ 'GET /api/sites': [gateway] });
      return reply(201, { id: gateway.id, checkinPreset: 'auto', initializationPresetId: null });
    },
  });
  fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
  await chooseService('平台类型', 'New API');
  fireEvent.click(screen.getByRole('button', { name: '签到' }));
  await chooseOption('签到方式', /示例面板/);
  fireEvent.change(screen.getByLabelText('手动签到地址'), { target: { value: '无效地址' } });
  await chooseService(field);
  expect(screen.queryByLabelText('手动签到地址')).toBeNull();
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '添加站点' }));
  expect(await screen.findByRole('dialog', { name: '添加连接' })).toBeTruthy();
});

it('编辑 OpenRouter 时能清除历史签到地址，不显示签到方式', async () => {
  server.on({ 'POST /api/trpc/usage.page': listUsageLogs([], {}), 'GET /api/trpc/sites.disabledModels': { siteId: 1, models: [] } });
  const old = 'https://legacy.example.test';
  server.on({
    'GET /api/sites': [{ ...gateway, externalCheckinUrl: old }],
    'GET /api/accounts': { accounts: [] },
    'PATCH /api/sites/:id': ({ body }: { body: { externalCheckinUrl?: string } }) => body.externalCheckinUrl === null
      ? { status: 'active', id: gateway.id }
      : reply(400, { message: '仍有旧签到地址' }),
  });
  renderPage(<SitesPage />, { path: '/sites?edit=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '编辑站点' }));
  const input = dialog.getByLabelText<HTMLInputElement>('手动签到地址');
  expect(input.value).toBe(old);
  expect(dialog.queryByText('签到方式')).toBeNull();
  fireEvent.change(input, { target: { value: '' } });
  fireEvent.click(dialog.getByRole('button', { name: '保存更改' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '编辑站点' })).toBeNull());
});

it('管理连接缺少可转发凭据时提供令牌入口，同时展示累计消费', async () => {
  server.on({
    'GET /api/sites': [gateway],
    'GET /api/accounts': { accounts: [
      account({ site: gateway, credentialMode: 'session', hasModelKey: false, balance: -1.5, balanceUsed: 12.5 }),
    ] },
  });
  renderPage(<SitesPage />, { path: '/sites' });
  expect(await screen.findByText('还没有可用于转发的模型 Key')).toBeTruthy();
  expect(screen.getByText(/累计消费/)).toBeTruthy();
  expect(screen.getByRole('link', { name: '新建或粘贴' }).getAttribute('href')).toBe('/tokens?accountId=1&create=1');
});

it('删除令牌前告知只移除本地记录', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session' })] },
    'GET /api/trpc/accountTokens.list': [token({ site: gateway, name: 'metapi' })],
  });
  renderPage(<TokensPage />, { path: '/tokens' });
  await screen.findByText('metapi');
  await chooseFromMenu('metapi', '删除');
  expect(await screen.findByText('仅移除本地记录，OpenRouter 上的 Key 仍然存在')).toBeTruthy();
});

it.each([true, false])('管理 Key 表单说明远端操作，自动创建为 %s 时按选择提交', async (create) => {
  server.on({
    'GET /api/sites': [gateway],
    'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': { status: 'active', accountId: 2, identityRevision: 1, initialization: { status: 'completed' } },
  });
  renderPage(<SitesPage />, { path: '/sites?connect=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
  expect(dialog.getByLabelText(/^API Key/)).toBeTruthy();
  expect(dialog.queryByText(notice)).toBeNull();
  fireEvent.click(dialog.getByRole('button', { name: '管理 Key' }));
  expect(dialog.queryByText(/Cookie|密码|签到|用户 ID|访问令牌|Session/)).toBeNull();
  fireEvent.change(dialog.getByLabelText('管理 Key'), { target: { value: 'sk-or-v1-example-management' } });
  const toggle = dialog.getByRole('switch', { name: '自动创建模型 Key' });
  expect(dialog.getByText(notice)).toBeTruthy();
  if (create) {
    fireEvent.change(dialog.getByRole('spinbutton', { name: /^消费限额/ }), { target: { value: '1.25' } });
  } else {
    fireEvent.click(toggle);
    expect(dialog.queryByText(notice)).toBeNull();
    expect(dialog.getByText(/还没有可用于转发的模型 Key/)).toBeTruthy();
  }
  fireEvent.click(dialog.getByRole('button', { name: '添加连接' }));
  await waitFor(() => expect(server.requests('POST /api/accounts')).toHaveLength(1));
  const body = server.requests('POST /api/accounts')[0]!.body as Record<string, unknown>;
  expect(body.credentialMode).toBe('session');
  for (const field of ['modelAllowlist', 'enabled', 'isDefault', 'name', 'token']) expect(body[field]).toBeUndefined();
  expect(body.autoCreateModelKey).toBe(create);
  expect(body.limitUsd).toBe(create ? 1.25 : undefined);
  expect(Boolean(body.creationId)).toBe(create);
});

it('没有模型 Key 时可以从连接入口新建或粘贴，限额不用面板的额度单位', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', hasModelKey: false, identityRevision: 7 })] },
    'GET /api/trpc/accountTokens.list': [],
    'POST /api/trpc/accountTokens.createUpstream': { committed: true, local: 'saved', id: 3, accountId: 1, coverage: { refresh: [], rebuild: null } },
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  expect(await dialog.findByText(notice)).toBeTruthy();
  fireEvent.click(dialog.getByRole('button', { name: '填写已有令牌' }));
  expect(dialog.getByLabelText('完整令牌')).toBeTruthy();
  expect(dialog.queryByText(notice)).toBeNull();
  fireEvent.click(dialog.getByRole('button', { name: '在站点上创建' }));
  fireEvent.change(dialog.getByRole('spinbutton', { name: /^消费限额/ }), { target: { value: '0.1' } });
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  await waitFor(() => expect(server.requests('POST /api/trpc/accountTokens.createUpstream')).toHaveLength(1));
  const body = server.requests('POST /api/trpc/accountTokens.createUpstream')[0]!.body as Record<string, unknown>;
  expect(body.limitUsd).toBe(0.1);
  expect(body.expectedIdentityRevision).toBe(7);
  expect(body.remainQuota).toBeUndefined();
  expect(body.creationId).toBeTruthy();
});

it('V2g 粘贴模型 Key 在列表刷新后仍发送首次选中的代次，不携带创建参数', async () => {
  const target = account({ site: gateway, credentialMode: 'session', identityRevision: 7 });
  const message = '连接身份已变更，请重新读取并验证';
  server.on({
    'GET /api/accounts': { accounts: [target] },
    'GET /api/trpc/accountTokens.list': [],
    'POST /api/trpc/accountTokens.save': keyError(409, message),
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  await dialog.findByText(notice);
  fireEvent.change(dialog.getByRole('spinbutton', { name: /^消费限额/ }), { target: { value: '1' } });
  fireEvent.click(dialog.getByRole('button', { name: '填写已有令牌' }));
  fireEvent.change(dialog.getByLabelText('完整令牌'), { target: { value: 'example-model' } });
  server.on({ 'GET /api/accounts': { accounts: [{ ...target, displayName: '已换绑', identityRevision: 8 }] } });
  act(() => invalidateDomains(['accounts']));
  await dialog.findByPlaceholderText('已换绑');
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  expect((await dialog.findByRole('alert')).textContent).toContain(message);
  const requests = server.requests('POST /api/trpc/accountTokens.save');
  expect(requests).toHaveLength(1);
  const body = requests[0]!.body as Record<string, unknown>;
  expect(body.expectedIdentityRevision).toBe(7);
  expect(body.token === 'example-model').toBe(true);
  expect(body.creationId).toBeUndefined();
  expect(body.limitUsd).toBeUndefined();
});

it.each([false, true])('自动建 Key 后重建失败时提示刷新模型并保留已保存的连接（后台任务=%s）', async (queued) => {
  const warning = '模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key';
  const result = {
    refreshedModels: true, rebuiltRoutes: false,
    coverageRefresh: {
      refresh: [{ accountId: 2, status: 'success', modelCount: 3 }],
      rebuild: { success: false, error: warning },
    },
  };
  server.on({
    'GET /api/sites': [gateway],
    'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': { status: 'active', accountId: 2, identityRevision: 1, initialization: queued ? { status: 'queued', taskId: 'init-2', reused: false } : { status: 'failed', failedSteps: ['routes'] } },
    'GET /api/trpc/tasks.watch': taskReply('init-2', { result }),
  });
  renderPage(<SitesPage />, { path: '/sites?connect=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
  fireEvent.click(dialog.getByRole('button', { name: '管理 Key' }));
  fireEvent.change(dialog.getByLabelText('管理 Key'), { target: { value: 'example-management' } });
  fireEvent.click(dialog.getByRole('button', { name: '添加连接' }));
  expect((await dialog.findByRole('alert')).textContent).toContain(queued ? warning : '资源已保存，路由重建失败');
  expect(screen.queryByText(/^连接已添加/)).toBeNull();
  expect(dialog.queryByRole('button', { name: '添加连接' })).toBeNull();
  expect(dialog.queryByRole('switch', { name: '自动创建模型 Key' })).toBeNull();
  expect(server.requests('POST /api/accounts')).toHaveLength(1);
  expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(queued ? 1 : 0);
});

it('网关返回 502 时提示先核对上游，不自动重复提交', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session' })] },
    'GET /api/trpc/accountTokens.list': [],
    'POST /api/trpc/accountTokens.createUpstream': reply(502, { message: 'Bad gateway' }),
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  await dialog.findByText(notice);
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  expect((await screen.findByRole('alert')).textContent).toContain('可能已创建，请先到 OpenRouter 核对');
  expect(server.requests('POST /api/trpc/accountTokens.createUpstream')).toHaveLength(1);
});

it('新建连接切换凭据类型和站点后，仍按站点复用本次创建 ID', async () => {
  server.on({
    'GET /api/sites': [gateway, { ...gateway, id: 2, name: '备用网关' }],
    'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': reply(502, { message: 'Bad gateway' }),
  });
  renderPage(<SitesPage />, { path: '/sites?connect=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
  const submit = async () => {
    fireEvent.click(dialog.getByRole('button', { name: '管理 Key' }));
    fireEvent.change(dialog.getByLabelText('管理 Key'), { target: { value: 'sk-or-v1-example-management' } });
    fireEvent.click(dialog.getByRole('button', { name: '添加连接' }));
    await dialog.findByRole('alert');
    const body = server.requests('POST /api/accounts').at(-1)!.body as { creationId: string };
    expect(z.uuidv4().safeParse(body.creationId).success).toBe(true);
    return body.creationId;
  };
  await chooseOption('所属站点', 'OpenRouter');
  const first = await submit();
  expect(await submit()).toBe(first);
  fireEvent.click(dialog.getByRole('button', { name: 'API Key' }));
  expect(await submit()).toBe(first);
  await chooseOption('所属站点', '备用网关');
  expect(await submit()).not.toBe(first);
  await chooseOption('所属站点', 'OpenRouter');
  expect(await submit()).toBe(first);
  expect(server.requests('POST /api/accounts')).toHaveLength(5);
});

it('创建令牌切换填写方式和所属连接后保留各自的创建 ID 及预期代次', async () => {
  server.on({
    'GET /api/accounts': { accounts: [
      account({ site: gateway, credentialMode: 'session', displayName: '连接甲', identityRevision: 3 }),
      account({ site: gateway, credentialMode: 'session', displayName: '连接乙', id: 2, identityRevision: 5 }),
    ] },
    'GET /api/trpc/accountTokens.list': [],
    'POST /api/trpc/accountTokens.createUpstream': keyError(400, '请求被拒绝', 'openrouter_rejected'),
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  await dialog.findByText(notice);
  const submit = async () => {
    fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
    await dialog.findByRole('alert');
    return server.requests('POST /api/trpc/accountTokens.createUpstream').at(-1)!.body as { creationId: string; expectedIdentityRevision: number };
  };
  const first = await submit();
  expect(z.uuidv4().safeParse(first.creationId).success).toBe(true);
  expect((await submit()).creationId).toBe(first.creationId);
  server.on({ 'GET /api/accounts': { accounts: [
    account({ site: gateway, credentialMode: 'session', displayName: '连接甲已换绑', identityRevision: 4 }),
    account({ site: gateway, credentialMode: 'session', displayName: '连接乙', id: 2, identityRevision: 5 }),
  ] } });
  act(() => invalidateDomains(['accounts']));
  await dialog.findByPlaceholderText('连接甲已换绑');
  fireEvent.click(dialog.getByRole('button', { name: '填写已有令牌' }));
  fireEvent.click(dialog.getByRole('button', { name: '在站点上创建' }));
  expect((await submit()).creationId).toBe(first.creationId);
  await chooseOption('所属连接', /连接乙/);
  const other = await submit();
  expect(other.creationId).not.toBe(first.creationId);
  expect(other.expectedIdentityRevision).toBe(5);
  await chooseOption('所属连接', /连接甲/);
  expect(await submit()).toMatchObject({ creationId: first.creationId, expectedIdentityRevision: 3 });
  expect(server.requests('POST /api/trpc/accountTokens.createUpstream')).toHaveLength(5);
});

it('建 Key 后刷新失败保留已提交的令牌和刷新提示，不能再次新建', async () => {
  const warning = '模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型';
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', identityRevision: 1 })] },
    'GET /api/trpc/accountTokens.list': [],
    'POST /api/trpc/accountTokens.createUpstream': {
      id: 3, accountId: 1, committed: true, local: 'saved',
      coverage: { refresh: [{ accountId: 1, status: 'failed' }], rebuild: null },

    },
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  await dialog.findByText(notice);
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  expect((await dialog.findByRole('alert')).textContent).toContain(warning);
  expect(dialog.queryByRole('button', { name: '创建令牌' })).toBeNull();
  expect(server.requests('POST /api/trpc/accountTokens.createUpstream')).toHaveLength(1);
});

it('上游 Key 只在打开后读取，改限额不覆盖周期，删除要再次确认且说明外部影响', async () => {
  const item = { expired: false, expiresAt: null, disabled: false, currentManagement: false, ref: 'one', name: '演示', label: 'sk-or-v1-key...001', local: 'disabled', limit: 10, remaining: 6, usage: 4, reset: 'daily' };
  const path = 'POST /api/trpc/accountTokens.openRouter';
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', identityRevision: 7 })] },
    'GET /api/trpc/accountTokens.list': [],
    [path]: ({ body }: { body: { action: string; changes?: { limit: number | null } } }) => {
      if (body.action === 'list') return { items: [item], localChanged: false };
      if (body.action === 'delete') return { item: null, missing: true, localChanged: false };
      return { item: { ...item, limit: body.changes?.limit, remaining: 0.25 }, localChanged: false };
    },
  });
  const page = renderPage(<TokensPage />, { path: '/tokens?accountId=1', width: 375 });
  const open = await screen.findByRole('button', { name: '管理上游 Key' });
  expect(server.requests(path)).toHaveLength(0);
  fireEvent.click(open);
  const dialog = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  expect(page.address()).toBe('/tokens?accountId=1&upstreamKeys=1');
  await dialog.findByText('演示');
  expect(dialog.getByText(/默认工作区/)).toBeTruthy();
  expect(dialog.getByText('本地已停用')).toBeTruthy();
  fireEvent.click(dialog.getByRole('button', { name: '修改限额' }));
  const save = dialog.getByRole<HTMLButtonElement>('button', { name: '保存限额' });
  const field = dialog.getByLabelText('消费限额（USD）');
  fireEvent.change(field, { target: { value: '' } });
  expect(save.disabled).toBe(true);
  fireEvent.change(field, { target: { value: '0' } });
  fireEvent.click(save);
  expect(await dialog.findByText('$0.25')).toBeTruthy();
  expect(server.requests(path)[1]?.body).toEqual({ action: 'update', siteId: 1, accountId: 1, expectedIdentityRevision: 7, ref: 'one', changes: { limit: 0 } });
  fireEvent.click(dialog.getByRole('button', { name: '修改限额' }));
  fireEvent.click(dialog.getByRole('button', { name: '不限额' }));
  fireEvent.click(dialog.getByRole('button', { name: '保存限额' }));
  await waitFor(() => expect(server.requests(path)[2]?.body).toMatchObject({ changes: { limit: null } }));
  fireEvent.click(await dialog.findByRole('button', { name: '删除上游 Key' }));
  expect(dialog.getByText(/演示.*不可恢复.*其他程序/)).toBeTruthy();
  expect(server.requests(path)).toHaveLength(3);
  fireEvent.click(dialog.getByRole('button', { name: '确认删除上游 Key' }));
  expect(await dialog.findByText('上游 Key 已不存在')).toBeTruthy();
  expect(server.requests(path)[3]?.body).toMatchObject({ action: 'delete', ref: 'one', confirm: true });
});

it('上游变更结果不明时停止提交，刷新后以重新读取的状态为准', async () => {
  const path = 'POST /api/trpc/accountTokens.openRouter';
  const item = { expired: false, expiresAt: null, disabled: false, currentManagement: false, ref: 'one', name: '演示', label: 'sk-or-v1-key...001', local: null, limit: 10, remaining: 6, usage: 4, reset: 'daily' };
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', identityRevision: 7 })] },
    'GET /api/trpc/accountTokens.list': [],
    [path]: { items: [item], localChanged: false },
  });
  renderPage(<TokensPage />, { path: '/tokens' });
  fireEvent.click(await screen.findByRole('button', { name: '管理上游 Key' }));
  const panel = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  const disable = await panel.findByRole<HTMLButtonElement>('button', { name: '停用上游' });
  server.on({ [path]: reply(502, { message: 'Bad Gateway' }) });
  fireEvent.click(disable);
  expect((await panel.findByRole('alert')).textContent).toBe('结果未确认，请刷新列表核对');
  expect(disable.disabled).toBe(true);
  expect(server.requests(path)).toHaveLength(2);
  server.on({ [path]: { items: [{ ...item, disabled: true }], localChanged: false } });
  fireEvent.click(panel.getByRole('button', { name: '刷新列表' }));
  expect((await panel.findByRole<HTMLButtonElement>('button', { name: '启用上游' })).disabled).toBe(false);
  expect(server.requests(path)).toHaveLength(3);
});

const keyEndpoint = 'POST /api/trpc/accountTokens.openRouter';
const tokenEndpoint = 'GET /api/trpc/accountTokens.list';
const upstreamKey = { expired: false, expiresAt: null, disabled: false, currentManagement: false, reset: null, ref: 'one', name: '研发', limit: 10, usage: 4, remaining: 6, local: 'enabled', label: 'sk-or-v1-dev...001' };

it('上游 Key 抽屉能从地址恢复，关闭后保留当前连接', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', identityRevision: 7 })] },
    [tokenEndpoint]: [],
    [keyEndpoint]: { items: [upstreamKey], localChanged: false },
  });
  const page = renderPage(<TokensPage />, { path: '/tokens?accountId=1&upstreamKeys=1' });
  const panel = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  await panel.findByText(upstreamKey.name);
  expect(server.requests(keyEndpoint).map(({ body }) => body)).toEqual([
    { action: 'list', accountId: 1, siteId: 1, expectedIdentityRevision: 7 },
  ]);
  fireEvent.click(panel.getByRole('button', { name: '关闭管理上游 Key' }));
  await waitFor(() => {
    expect(page.address()).toBe('/tokens?accountId=1');
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

async function openUpstreamKeys() {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', identityRevision: 7 })] },
    [tokenEndpoint]: [token({ site: gateway, name: '原令牌' })],
    [keyEndpoint]: { items: [upstreamKey], localChanged: false },
  });
  renderPage(<TokensPage />, { path: '/tokens' });
  await screen.findByText('原令牌');
  fireEvent.click(await screen.findByRole('button', { name: '管理上游 Key' }));
  const panel = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  await panel.findByText('研发');
  expect(server.requests(tokenEndpoint)).toHaveLength(1);
  return panel;
}

it('上游操作完成而本地未同步时，按回执限制操作，直到刷新成功', async () => {
  const panel = await openUpstreamKeys();
  const message = '上游操作已完成，本地状态未同步，请刷新列表核对';
  server.on({ [keyEndpoint]: keyError(409, message, 'refresh_required') });
  fireEvent.click(panel.getByRole('button', { name: '停用上游' }));
  expect((await panel.findByRole('alert')).textContent).toBe(message);
  expect(panel.getByRole<HTMLButtonElement>('button', { name: '修改限额' }).disabled).toBe(true);
  server.on({ [keyEndpoint]: keyError(502, '读取失败', 'unavailable') });
  fireEvent.click(panel.getByRole('button', { name: '刷新列表' }));
  await panel.findByText('读取失败');
  expect(panel.queryByRole('button', { name: '停用上游' })).toBeNull();
  server.on({ [keyEndpoint]: { items: [{ ...upstreamKey, disabled: true }], localChanged: true } });
  fireEvent.click(panel.getByRole('button', { name: '刷新列表' }));
  expect((await panel.findByRole<HTMLButtonElement>('button', { name: '启用上游' })).disabled).toBe(false);
  expect(server.requests(keyEndpoint).map((req) => req.body)).toMatchObject([
    { action: 'list' }, { action: 'update' }, { action: 'list' }, { action: 'list' },
  ]);
});

it.each(['响应丢失', '明确失败', '成功但本地无变化'])('上游写入后刷新本地令牌，失败后成功读回也刷新（%s）', async (outcome) => {
  const panel = await openUpstreamKeys();
  const success = outcome === '成功但本地无变化';
  server.on({
    [keyEndpoint]: success ? { item: { ...upstreamKey, disabled: true }, localChanged: false }
      : outcome === '响应丢失' ? reply(502) : keyError(409, '连接已变更'),
  });
  fireEvent.click(panel.getByRole('button', { name: '停用上游' }));
  if (success) await panel.findByText('上游 Key 已更新');
  else await panel.findByRole('alert');
  await waitFor(() => expect(server.requests(tokenEndpoint)).toHaveLength(2));
  if (success) return;
  server.on({
    [keyEndpoint]: { items: [{ ...upstreamKey, disabled: true }], localChanged: false },
    [tokenEndpoint]: [token({ site: gateway, name: '恢复读取的令牌', enabled: false })],
  });
  fireEvent.click(panel.getByRole('button', { name: '刷新列表' }));
  await panel.findByRole('button', { name: '启用上游' });
  fireEvent.click(panel.getByRole('button', { name: '关闭管理上游 Key' }));
  expect(await screen.findByText('恢复读取的令牌')).toBeTruthy();
  expect(server.requests(tokenEndpoint)).toHaveLength(3);
});

it('V2g 在上游写入期间关闭抽屉仍会完成请求并刷新父页面', async () => {
  const panel = await openUpstreamKeys();
  const pending = deferred<unknown>();
  server.on({ [keyEndpoint]: () => pending.promise });
  fireEvent.click(panel.getByRole('button', { name: '停用上游' }));
  await panel.findByText('正在提交上游 Key 操作…');
  fireEvent.click(panel.getByRole('button', { name: '关闭管理上游 Key' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  server.on({ [tokenEndpoint]: [token({ site: gateway, name: '关闭后读取的令牌', enabled: false })] });
  await act(async () => pending.resolve({ item: { ...upstreamKey, disabled: true }, localChanged: true }));
  expect(await screen.findByText('关闭后读取的令牌')).toBeTruthy();
  expect(server.requests(keyEndpoint)).toHaveLength(2);
});

it.each(['写入回执丢失', '列表读取失败'])('%s后关闭再打开也要恢复父页面，之后普通打开不重复刷新', async (outcome) => {
  const panel = await openUpstreamKeys();
  const writing = outcome === '写入回执丢失';
  server.on({ [keyEndpoint]: writing ? reply(502) : keyError(502, '读取失败', 'unavailable') });
  fireEvent.click(panel.getByRole('button', { name: writing ? '停用上游' : '刷新列表' }));
  await panel.findByText(writing ? '结果未确认，请刷新列表核对' : '读取失败');
  const beforeReopen = writing ? 2 : 1;
  await waitFor(() => expect(server.requests(tokenEndpoint)).toHaveLength(beforeReopen));
  fireEvent.click(panel.getByRole('button', { name: '关闭管理上游 Key' }));
  server.on({
    [keyEndpoint]: { items: [{ ...upstreamKey, disabled: true }], localChanged: false },
    [tokenEndpoint]: [token({ site: gateway, name: '重开后读取的令牌', enabled: false })],
  });
  for (let index = 0; index < 2; index++) {
    fireEvent.click(await screen.findByRole('button', { name: '管理上游 Key' }));
    const reopened = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
    await reopened.findByRole('button', { name: '启用上游' });
    fireEvent.click(reopened.getByRole('button', { name: '关闭管理上游 Key' }));
    expect(await screen.findByText('重开后读取的令牌')).toBeTruthy();
    expect(server.requests(tokenEndpoint)).toHaveLength(beforeReopen + 1);
  }
});
