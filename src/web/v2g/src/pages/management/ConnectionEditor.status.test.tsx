// @vitest-environment jsdom
import { listUsageLogs } from '@/demo/fixtures/usage';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderPage, server, setupPageTests } from '@/testing/page';
import { managementAccount, managementSite } from '@/demo/fixtures/resources';
import { ConnectionEditor } from './ConnectionEditor';
import { api, type ManagementAccount } from './resourceQueries';

setupPageTests();
const site = managementSite('Normal', 0);
const expired = { ...managementAccount('Normal', 0, 0), status: 'expired' };
const saved = { success: true as const, id: expired.id, identityRevision: 2 };

beforeEach(() => {
  server.on({ 'POST /api/trpc/usage.page': listUsageLogs([], {}), 'GET /api/oauth/connections': { items: [], total: 0, limit: 50, offset: 0 } });
  vi.spyOn(api, 'listSites').mockResolvedValue([site]);
  vi.spyOn(api, 'listOAuthProviders').mockResolvedValue({
    defaults: { systemProxyConfigured: false }, providers: [{ provider: 'codex', label: 'Codex', platform: 'codex', enabled: true, loginType: 'oauth', requiresProjectId: false, supportsDirectAccountRouting: true, supportsCloudValidation: true, supportsNativeProxy: true }],
  });
});

async function openEditor(value?: ManagementAccount) {
  const update = vi.spyOn(api, 'updateManagementAccount').mockResolvedValue(saved);
  vi.spyOn(api, 'verifyAccount').mockResolvedValue({ verified: true, credentialMode: 'apikey', modelCount: 1 });
  const close = vi.fn();
  renderPage(<ConnectionEditor value={value} siteId={String(site.id)} onClose={close} />);
  if (value?.oauthProvider) await screen.findByRole('button', { name: 'Codex' });
  else if (value?.status === 'expired') await screen.findByRole('combobox', { name: '所属站点' });
  else if (!value) await screen.findByTitle(site.name);
  else await screen.findByRole('switch', { name: '启用连接' });
  return { update, close };
}

const enabledSwitch = (checked: boolean) => screen.getByRole('switch', { name: '启用连接', checked });
const save = () => fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
const add = () => fireEvent.click(screen.getByRole('button', { name: '添加连接' }));
async function openAdvanced() {
  fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
  await screen.findByRole('switch', { name: '启用连接' });
}
const fillKey = (value: string) => fireEvent.change(screen.getByLabelText(/^API Key/), { target: { value } });

it.each(['active', 'disabled'])('编辑 %s 连接时保留开关与提交状态', async (status) => {
  const { update, close } = await openEditor({ ...expired, status });
  expect(enabledSwitch(status === 'active')).toBeTruthy();
  expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
  fireEvent.change(screen.getByLabelText('连接名称'), { target: { value: '重命名' } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update.mock.calls[0][1]).toMatchObject({ status });
});

it('新增连接默认启用，名称留空时使用站点名称', async () => {
  vi.mocked(api.listSites).mockResolvedValue([{ ...site, accountCount: 0 }]);
  const create = vi.spyOn(api, 'createAccount').mockResolvedValue({ status: 'active', accountId: saved.id, identityRevision: 2, initialization: { status: 'completed' } });
  const { close } = await openEditor();
  await openAdvanced();
  expect(enabledSwitch(true)).toBeTruthy();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0]).toMatchObject({ status: 'active', accessToken: 'sk-new', displayName: site.name });
});

it('关闭开关后新增的连接保持停用', async () => {
  const create = vi.spyOn(api, 'createAccount').mockResolvedValue({ status: 'active', accountId: saved.id, identityRevision: 2, initialization: { status: 'completed' } });
  const { close } = await openEditor();
  await openAdvanced();
  fireEvent.change(screen.getByLabelText('连接名称'), { target: { value: '新连接' } });
  fillKey('sk-new');
  fireEvent.click(enabledSwitch(true));
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0]).toMatchObject({ status: 'disabled', displayName: '新连接' });
});

it('DeepSeek 新连接按预设补录推荐模型并跳过验证', async () => {
  vi.mocked(api.listSites).mockResolvedValue([{ ...site, url: 'https://api.deepseek.com/v1' }]);
  const create = vi.spyOn(api, 'createAccount').mockResolvedValue({ status: 'active', accountId: saved.id, identityRevision: 2, initialization: { status: 'completed' } });
  const addModels = vi.spyOn(api, 'addAccountAvailableModels').mockResolvedValue({ id: saved.id });
  const { close } = await openEditor();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0]).toMatchObject({ skipModelFetch: true });
  expect(addModels).toHaveBeenCalledWith(saved.id, ['deepseek-flash', 'deepseek-v4-pro'], expect.anything());
});

it('旧 MiniMax 站点新建连接时读取模型列表，不把推荐项写成手动模型', async () => {
  vi.mocked(api.listSites).mockResolvedValue([{ ...site, url: 'https://api.minimaxi.com' }]);
  const create = vi.spyOn(api, 'createAccount').mockResolvedValue({ status: 'active', accountId: saved.id, identityRevision: 2, initialization: { status: 'completed' } });
  const addModels = vi.spyOn(api, 'addAccountAvailableModels').mockResolvedValue({ id: saved.id });
  const { close } = await openEditor();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0].skipModelFetch).not.toBe(true);
  expect(addModels).not.toHaveBeenCalled();
});

it('只支持授权的内置站点不进入普通编辑器，也不请求订阅提供商', async () => {
  const codex = { ...site, platform: 'codex', url: 'https://chatgpt.com/backend-api/codex', connectionModes: [] };
  vi.mocked(api.listSites).mockResolvedValue([codex]);
  renderPage(<ConnectionEditor siteId={String(site.id)} onClose={vi.fn()} />);
  await screen.findByText('还没有站点');
  expect(screen.queryByLabelText(/^API Key/)).toBeNull();
  expect(screen.queryByRole('button', { name: /OAuth/ })).toBeNull();
  expect(api.listOAuthProviders).not.toHaveBeenCalled();
});

it('连接已保存但没有读到模型时保持打开，再次保存重新提交凭据', async () => {
  const refresh = (row: { status: 'success' | 'failed'; errorMessage?: string; modelCount?: number }) => ({ ...saved, coverageRefresh: { refresh: [{ accountId: expired.id, ...row }], rebuild: null } });
  const { update, close } = await openEditor(expired);
  update
    .mockResolvedValueOnce(refresh({ status: 'failed', errorMessage: '模型获取失败，API Key 已无效' }))
    .mockResolvedValueOnce(refresh({ status: 'success', modelCount: 3 }));
  fillKey('sk-wrong');
  save();
  expect((await screen.findByRole('alert')).textContent).toContain('模型获取失败，API Key 已无效');
  expect(close).not.toHaveBeenCalled();
  fillKey('sk-right');
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update.mock.calls[1][1]).toMatchObject({ apiToken: 'sk-right', expectedIdentityRevision: 2 });
});

it('过期连接默认开启，只改备注不提交状态或凭据', async () => {
  const { update, close } = await openEditor(expired);
  fireEvent.click(screen.getByRole('button', { name: '备注、排序和成本' }));
  expect(enabledSwitch(true)).toBeTruthy();
  fireEvent.change(screen.getByLabelText('备注'), { target: { value: '更新备注' } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  const payload = update.mock.calls[0][1];
  expect(payload.note).toBe('更新备注');
  expect(payload).not.toHaveProperty('status');
  expect(payload).not.toHaveProperty('apiToken');
});

it.each([
  { mode: 'apikey', label: /^API Key/, field: 'apiToken', value: 'sk-new' },
  { mode: 'session', label: /^站点级访问令牌/, field: 'accessToken', value: 'new-session' },
] as const)('更换过期 $mode 凭据时一次保存且不指定状态', async ({ mode, label, field, value }) => {
  vi.mocked(api.listSites).mockResolvedValue([{ ...site, platform: 'new-api', connectionModes: ['apikey', 'session', 'password'] }]);
  const { update, close } = await openEditor({ ...expired, credentialMode: mode });
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update).toHaveBeenCalledOnce();
  expect(update.mock.calls[0][1]).toMatchObject({ [field]: value, expectedIdentityRevision: 1 });
  expect(update.mock.calls[0][1]).not.toHaveProperty('status');
});

it('停用已提交但模型发现失败，重新打开开关后重试明确提交 active', async () => {
  const { update, close } = await openEditor(expired);
  update.mockResolvedValueOnce({
    ...saved,
    coverageRefresh: { refresh: [{ accountId: expired.id, status: 'failed', errorMessage: '读取模型失败' }], rebuild: null },
  });
  fireEvent.click(enabledSwitch(true));
  fillKey('replacement');
  save();
  expect((await screen.findByRole('alert')).textContent).toContain('读取模型失败');
  expect(update.mock.calls[0][1]).toMatchObject({ status: 'disabled' });

  const refresh = vi.spyOn(api, 'refreshAccountCoverage').mockResolvedValue({
    success: true, result: { accountId: expired.id, status: 'success', modelCount: 1 },
  });
  fireEvent.click(enabledSwitch(false));
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(refresh).toHaveBeenCalledWith(expired.id, 2, expect.anything());
  expect(update).toHaveBeenCalledTimes(2);
  expect(update.mock.calls[1][1]).toMatchObject({ status: 'active', expectedIdentityRevision: 2 });
});

it('过期 OAuth 连接重新授权后保存表单沿用新代次且不覆盖状态', async () => {
  const oauth = { provider: 'codex', sessionId: crypto.randomUUID() };
  vi.spyOn(api, 'startOAuthRebind').mockResolvedValue({
    ...oauth, authorizationUrl: 'https://example.com/auth',
    instructions: { redirectUri: 'https://example.com/callback', callbackPath: '/callback', callbackPort: 443, manualCallbackDelayMs: 0 },
  });
  vi.spyOn(api, 'watchOAuthSession').mockResolvedValue({
    ...oauth, status: 'success', siteId: site.id, revision: 2, createdAt: 'now', updatedAt: 'now', expiresAt: 'later', accountId: expired.id, identityRevision: 2,
  });
  const { update, close } = await openEditor({ ...expired, credentialMode: 'session', oauthProvider: oauth.provider });
  fireEvent.click(screen.getByRole('button', { name: '开始 OAuth 授权' }));
  await screen.findByText('授权已完成。');
  fireEvent.change(screen.getByLabelText('连接名称'), { target: { value: '重新授权的账号' } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update.mock.calls[0][1]).toMatchObject({ expectedIdentityRevision: 2 });
  expect(update.mock.calls[0][1]).not.toHaveProperty('status');
});

it('连接异常时写明原因，不认识的英文可以查看原文', async () => {
  const reason = 'upstream edge proxy rejected handshake';
  await openEditor({ ...expired, status: 'active', runtimeHealth: { state: 'unhealthy', reason, checkedAt: null } });
  expect(screen.getByText('站点返回了无法识别的错误')).toBeTruthy();
  expect(screen.queryByText(reason)).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: '查看原文' }));
  expect(screen.getByText(reason)).toBeTruthy();
});
