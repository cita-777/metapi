// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { clearAuthSession, persistAuthSession } from '../../../../authSession';
import { managementAccount, managementSite } from '@/demo/fixtures/resources';
import { I18nProvider } from '@/i18n';
import { ConnectionEditor } from './ConnectionEditor';
import { api, type ManagementAccount } from './resourceQueries';

declare const jsdom: { window: Window };
const site = managementSite('Normal', 0);
const expired = { ...managementAccount('Normal', 0, 0), status: 'expired' };
const saved = { success: true as const, id: expired.id, identityRevision: 2 };

beforeEach(() => {
  vi.stubGlobal('localStorage', jsdom.window.localStorage);
  localStorage.setItem('app_language', 'zh');
  persistAuthSession(undefined, 'test-admin');
  // jsdom 缺少抽屉、折叠区和站点选择器使用的浏览器 API。
  Object.defineProperty(Element.prototype, 'animate', {
    configurable: true, value: () => ({ cancel() {}, finished: Promise.resolve() }),
  });
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal('SVGGeometryElement', window.SVGElement);
  vi.spyOn(api, 'getManagementSites').mockResolvedValue([site]);
  vi.spyOn(api, 'getOAuthProviders').mockResolvedValue({
    providers: [{ provider: 'codex', label: 'Codex', platform: 'codex', enabled: true, loginType: 'oauth', requiresProjectId: false, supportsDirectAccountRouting: true, supportsCloudValidation: true, supportsNativeProxy: true }],
  });
});

afterEach(() => {
  cleanup();
  clearAuthSession();
  Reflect.deleteProperty(Element.prototype, 'animate');
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function openEditor(value?: ManagementAccount) {
  const update = vi.spyOn(api, 'updateManagementAccount').mockResolvedValue(saved);
  vi.spyOn(api, 'verifyToken').mockResolvedValue({ success: true, tokenType: 'apikey', modelCount: 1 });
  const close = vi.fn();
  render(<I18nProvider><ConnectionEditor value={value} siteId={String(site.id)} onClose={close} /></I18nProvider>);
  if (value?.oauthProvider) await screen.findByRole('button', { name: 'Codex' });
  else await screen.findByTitle(site.name);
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
  await openAdvanced();
  expect(enabledSwitch(status === 'active')).toBeTruthy();
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update.mock.calls[0][1]).toMatchObject({ status });
});

it('新增连接默认启用，名称留空时使用站点名称', async () => {
  vi.mocked(api.getManagementSites).mockResolvedValue([{ ...site, accountCount: 0 }]);
  const create = vi.spyOn(api, 'addManagementAccount').mockResolvedValue(saved);
  const { close } = await openEditor();
  await openAdvanced();
  expect(enabledSwitch(true)).toBeTruthy();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0]).toMatchObject({ status: 'active', accessToken: 'sk-new', displayName: site.name });
});

it('关闭开关后新增的连接保持停用', async () => {
  const create = vi.spyOn(api, 'addManagementAccount').mockResolvedValue(saved);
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
  vi.mocked(api.getManagementSites).mockResolvedValue([{ ...site, url: 'https://api.deepseek.com/v1' }]);
  const create = vi.spyOn(api, 'addManagementAccount').mockResolvedValue(saved);
  const addModels = vi.spyOn(api, 'addAccountAvailableModels').mockResolvedValue({ success: true });
  const { close } = await openEditor();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0]).toMatchObject({ skipModelFetch: true });
  expect(addModels).toHaveBeenCalledWith(saved.id, ['deepseek-flash', 'deepseek-v4-pro'], expect.anything());
});

it('旧 MiniMax 站点新建连接时读取模型列表，不把推荐项写成手动模型', async () => {
  vi.mocked(api.getManagementSites).mockResolvedValue([{ ...site, url: 'https://api.minimaxi.com' }]);
  const create = vi.spyOn(api, 'addManagementAccount').mockResolvedValue(saved);
  const addModels = vi.spyOn(api, 'addAccountAvailableModels').mockResolvedValue({ success: true });
  const { close } = await openEditor();
  fillKey('sk-new');
  add();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(create.mock.calls[0][0].skipModelFetch).not.toBe(true);
  expect(addModels).not.toHaveBeenCalled();
});

it('只支持授权的内置站点不进入普通编辑器，也不请求订阅提供商', async () => {
  const codex = { ...site, platform: 'codex', url: 'https://chatgpt.com/backend-api/codex', connectionModes: [] };
  vi.mocked(api.getManagementSites).mockResolvedValue([codex]);
  render(<I18nProvider><ConnectionEditor siteId={String(site.id)} onClose={vi.fn()} /></I18nProvider>);
  await screen.findByText('还没有站点');
  expect(screen.queryByLabelText(/^API Key/)).toBeNull();
  expect(screen.queryByRole('button', { name: /OAuth/ })).toBeNull();
  expect(api.getOAuthProviders).not.toHaveBeenCalled();
});

it('连接已保存但没有读到模型时保持打开，再次保存重新提交凭据', async () => {
  const refresh = (row: object) => ({ ...saved, coverageRefresh: { refresh: [{ accountId: expired.id, ...row }], rebuild: null } });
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
  await openAdvanced();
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
  vi.mocked(api.getManagementSites).mockResolvedValue([{ ...site, platform: 'new-api' }]);
  const { update, close } = await openEditor({ ...expired, credentialMode: mode });
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update).toHaveBeenCalledOnce();
  expect(update.mock.calls[0][1]).toMatchObject({ [field]: value, expectedIdentityRevision: 1 });
  expect(update.mock.calls[0][1]).not.toHaveProperty('status');
});

it('停用已提交但补录模型失败，重新打开开关后重试明确提交 active', async () => {
  vi.spyOn(api, 'addAccountAvailableModels')
    .mockRejectedValueOnce(new Error('补录失败'))
    .mockResolvedValueOnce({ success: true });
  const { update, close } = await openEditor(expired);
  await openAdvanced();
  fireEvent.click(enabledSwitch(true));
  fireEvent.change(screen.getByRole('textbox', { name: '手动补充模型' }), { target: { value: 'gpt-new' } });
  fireEvent.click(screen.getByRole('button', { name: '添加' }));
  save();
  await screen.findByText('补录失败');
  expect(update.mock.calls[0][1]).toMatchObject({ status: 'disabled' });

  fireEvent.click(enabledSwitch(false));
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update).toHaveBeenCalledTimes(2);
  expect(update.mock.calls[1][1]).toMatchObject({ status: 'active', expectedIdentityRevision: 2 });
});

it('过期 OAuth 连接重新授权后保存表单沿用新代次且不覆盖状态', async () => {
  const oauth = { provider: 'codex', state: 'test-state' };
  vi.spyOn(api, 'rebindOAuthConnection').mockResolvedValue({
    ...oauth, authorizationUrl: 'https://example.com/auth',
    instructions: { redirectUri: 'https://example.com/callback', callbackPath: '/callback', callbackPort: 443, manualCallbackDelayMs: 0 },
  });
  vi.spyOn(api, 'getOAuthSession').mockResolvedValue({
    ...oauth, status: 'success', accountId: expired.id, identityRevision: 2,
  });
  const { update, close } = await openEditor({ ...expired, credentialMode: 'session', oauthProvider: oauth.provider });
  fireEvent.click(screen.getByRole('button', { name: '开始 OAuth 授权' }));
  await screen.findByText('授权已完成。');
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
