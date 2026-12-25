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
  // jsdom 缺少抽屉和站点选择器使用的浏览器 API。
  Object.defineProperty(Element.prototype, 'animate', {
    configurable: true, value: () => ({ cancel() {}, finished: Promise.resolve() }),
  });
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  vi.spyOn(api, 'getManagementSites').mockResolvedValue([site]);
  vi.spyOn(api, 'getOAuthProviders').mockResolvedValue({ providers: [] });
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
  const close = vi.fn();
  render(<I18nProvider><ConnectionEditor value={value} siteId={String(site.id)} onClose={close} /></I18nProvider>);
  await screen.findByTitle(site.name);
  return { update, close };
}

const enabledSwitch = (checked: boolean) => screen.getByRole('switch', { name: '启用连接', checked });
const save = () => fireEvent.click(screen.getByRole('button', { name: '保存更改' }));

it.each(['active', 'disabled'])('编辑 %s 连接时保留开关与提交状态', async (status) => {
  const { update, close } = await openEditor({ ...expired, status });
  expect(enabledSwitch(status === 'active')).toBeTruthy();
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(update.mock.calls[0][1]).toMatchObject({ status });
});

it('新增连接仍默认关闭并提交 disabled', async () => {
  const add = vi.spyOn(api, 'addManagementAccount').mockResolvedValue(saved);
  const { close } = await openEditor();
  expect(enabledSwitch(false)).toBeTruthy();
  fireEvent.change(screen.getByLabelText('连接名称'), { target: { value: '新连接' } });
  fireEvent.change(screen.getByLabelText(/^API Key/), { target: { value: 'sk-new' } });
  save();
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(add.mock.calls[0][0]).toMatchObject({ status: 'disabled', accessToken: 'sk-new' });
});

it('过期连接默认开启，只改备注不提交状态或凭据', async () => {
  const { update, close } = await openEditor(expired);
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
  { mode: 'session', label: /^Session \/ Cookie/, field: 'accessToken', value: 'new-session' },
] as const)('更换过期 $mode 凭据时一次保存且不指定状态', async ({ mode, label, field, value }) => {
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
  fireEvent.click(enabledSwitch(true));
  fireEvent.change(screen.getByLabelText('手工补录模型模型标识'), { target: { value: 'gpt-new' } });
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
