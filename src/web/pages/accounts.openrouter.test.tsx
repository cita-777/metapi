// @vitest-environment jsdom
import { z } from 'zod';
import { MemoryRouter } from 'react-router-dom';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import { deferred } from '../test-utils/deferred.js';
import Accounts from './Accounts.js';
import { TokensPanel } from './tokens/TokensPanel.js';

const { manageOpenRouterKeys, addAccount, addAccountToken, getAccountsSnapshot, getAccountTokens, getTask } = vi.hoisted(() => ({
  manageOpenRouterKeys: vi.fn(),
  addAccount: vi.fn(),
  addAccountToken: vi.fn(),
  getAccountsSnapshot: vi.fn(),
  getAccountTokens: vi.fn(async (): Promise<unknown[]> => []),
  getTask: vi.fn(),
}));
const gateway = { id: 1, name: 'OpenRouter', platform: 'openrouter', status: 'active' };
const connection = { id: 1, identityRevision: 6, siteId: 1, site: gateway, credentialMode: 'session', username: '甲', status: 'active', hasModelKey: false };
vi.mock('../api.js', () => ({
  api: {
    manageOpenRouterKeys,
    getAccountsSnapshot,
    getTask,
    getAccountTokens,
    addAccountToken,
    verifyToken: async () => ({ success: true, tokenType: 'session' }),
    addAccount,
  },
}));

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

it('旧版添加 API Key 可以改用管理 Key，在确认创建之前显示 USD 限额和说明', async () => {
  addAccount.mockResolvedValue({ id: 1, success: true });
  getAccountsSnapshot.mockResolvedValue({ accounts: [], sites: [gateway, { ...gateway, id: 2, name: '面板', platform: 'new-api' }] });
  render(
    <MemoryRouter initialEntries={['/accounts?segment=apikey&siteId=1&create=1']}>
      <ToastProvider><Accounts /></ToastProvider>
    </MemoryRouter>,
  );
  fireEvent.click(await screen.findByRole('button', { name: '改用管理 Key' }));
  fireEvent.click(await screen.findByRole('combobox', { name: /OpenRouter/ }));
  fireEvent.click(await screen.findByRole('option', { name: /^面板/ }));
  expect(screen.getByRole('button', { name: '账号密码登录' })).toBeTruthy();
  fireEvent.click(screen.getByRole('combobox', { name: /面板/ }));
  fireEvent.click(await screen.findByRole('option', { name: /^OpenRouter/ }));
  const field = await screen.findByLabelText('管理 Key');
  expect(screen.queryByRole('button', { name: '账号密码登录' })).toBeNull();
  expect(screen.getByText('保存后会在你的 OpenRouter 账号中新建一个模型 Key')).toBeTruthy();
  fireEvent.change(field, { target: { value: 'sk-or-v1-example-management' } });
  fireEvent.change(screen.getByLabelText('消费限额（USD）'), { target: { value: '0.35' } });
  fireEvent.click(screen.getByRole('button', { name: '验证管理 Key' }));
  const submit = screen.getByRole<HTMLButtonElement>('button', { name: '添加连接' });
  await waitFor(() => expect(submit.disabled).toBe(false));
  fireEvent.click(submit);
  await waitFor(() => expect(addAccount).toHaveBeenCalledTimes(1));
  const [body] = addAccount.mock.calls[0]!;
  for (const field of ['modelAllowlist', 'enabled', 'isDefault', 'name', 'token']) expect(body[field]).toBeUndefined();
  expect(body.autoCreateModelKey).toBe(true);
  expect(body.limitUsd).toBe(0.35);
  expect(body.creationId).toBeTruthy();
});

it.each([375, 1320])('旧版 %i 宽度下只给令牌页可选的连接显示新建或粘贴', async (width) => {
  vi.stubGlobal('innerWidth', width);
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [
    connection,
    { ...connection, id: 2, username: '乙', status: 'disabled' },
    { ...connection, id: 3, username: '丙', status: 'expired' },
    { ...connection, id: 4, username: '丁', site: { ...gateway, status: 'disabled' } },
  ] });
  render(<MemoryRouter initialEntries={['/accounts']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  await screen.findByText('丙');
  expect(screen.getAllByRole('button', { name: '新建或粘贴' })).toHaveLength(1);
});

it('旧版添加管理连接时重选站点、切走再切回都复用对应创建 ID', async () => {
  getAccountsSnapshot.mockResolvedValue({ accounts: [], sites: [gateway, { ...gateway, id: 2, name: '备用' }] });
  addAccount.mockRejectedValue(new Error('可能已创建，请先到 OpenRouter 核对，勿重复提交'));
  render(<MemoryRouter initialEntries={['/accounts?siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  const submit = async () => {
    fireEvent.change(await screen.findByLabelText('管理 Key'), { target: { value: 'sk-or-v1-example-management' } });
    fireEvent.click(screen.getByRole('button', { name: '验证管理 Key' }));
    const button = screen.getByRole<HTMLButtonElement>('button', { name: '添加连接' });
    await waitFor(() => expect(button.disabled).toBe(false));
    const count = addAccount.mock.calls.length;
    fireEvent.click(button);
    await waitFor(() => expect(addAccount).toHaveBeenCalledTimes(count + 1));
    return addAccount.mock.calls.at(-1)![0].creationId;
  };
  const select = async (name: RegExp) => {
    fireEvent.click(screen.getByRole('combobox', { name: /\(openrouter\)/ }));
    fireEvent.click(await screen.findByRole('option', { name }));
  };
  const first = await submit();
  expect(z.uuidv4().safeParse(first).success).toBe(true);
  expect(await submit()).toBe(first);
  await select(/^OpenRouter/);
  expect(await submit()).toBe(first);
  await select(/^备用/);
  expect(await submit()).not.toBe(first);
  await select(/^OpenRouter/);
  expect(await submit()).toBe(first);
});

it('旧版令牌页切走再切回同一连接时复用创建 ID，关闭后重新生成', async () => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [connection, { ...connection, id: 2, username: '乙' }] });
  addAccountToken.mockRejectedValue(new Error('可能已创建，请先到 OpenRouter 核对，勿重复提交'));
  render(<MemoryRouter initialEntries={['/accounts?segment=tokens&accountId=1&create=1']}><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  const submit = async () => {
    const count = addAccountToken.mock.calls.length;
    fireEvent.click(await screen.findByRole('button', { name: '保存模型 Key' }));
    await waitFor(() => expect(addAccountToken).toHaveBeenCalledTimes(count + 1));
    return addAccountToken.mock.calls.at(-1)![0].creationId;
  };
  const select = async (name: RegExp) => {
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.click(dialog.getByRole('combobox'));
    fireEvent.click(await dialog.findByRole('option', { name }));
  };
  const first = await submit();
  expect(z.uuidv4().safeParse(first).success).toBe(true);
  expect(await submit()).toBe(first);
  await select(/^乙/);
  expect(await submit()).not.toBe(first);
  await select(/^甲/);
  expect(await submit()).toBe(first);
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '取消' }));
  fireEvent.click(screen.getByRole('button', { name: '+ 新增令牌' }));
  expect(await submit()).not.toBe(first);
});

it('旧版令牌页提交首次选中连接的代次，换绑冲突时保留表单且不重试', async () => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [connection] });
  addAccountToken.mockRejectedValue(new Error('连接身份已变更，请重新读取并验证'));
  render(<MemoryRouter initialEntries={['/accounts?segment=tokens&accountId=1&create=1']}><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  fireEvent.click(await screen.findByRole('button', { name: '保存模型 Key' }));
  await screen.findByText('连接身份已变更，请重新读取并验证');
  expect(addAccountToken).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
    accountId: 1, expectedIdentityRevision: 6, creationId: expect.any(String),
  }));
  expect(screen.getByRole('dialog')).toBeTruthy();
});

it('旧版粘贴模型 Key 发送首次选中连接的代次，不携带创建参数', async () => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [connection] });
  addAccountToken.mockRejectedValue(new Error('连接身份已变更，请重新读取并验证'));
  render(<MemoryRouter initialEntries={['/accounts?segment=tokens&accountId=1&create=1']}><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  const dialog = within(await screen.findByRole('dialog'));
  fireEvent.change(dialog.getByRole('spinbutton', { name: /^消费限额/ }), { target: { value: '1' } });
  fireEvent.click(dialog.getByLabelText('粘贴已有模型 Key'));
  fireEvent.change(dialog.getByLabelText('模型 Key'), { target: { value: 'example-model' } });
  fireEvent.click(dialog.getByRole('button', { name: '保存模型 Key' }));
  await screen.findByText('连接身份已变更，请重新读取并验证');
  expect(addAccountToken).toHaveBeenCalledTimes(1);
  const body = addAccountToken.mock.calls[0]![0];
  expect(body.expectedIdentityRevision).toBe(6);
  expect(body.token === 'example-model').toBe(true);
  expect(body.creationId).toBeUndefined();
  expect(body.limitUsd).toBeUndefined();
});

const savedWarning = '模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型';
const incomplete = { refresh: [{ status: 'failed', accountId: 1, errorMessage: savedWarning }], rebuild: null };

it.each([
  ['模型发现', incomplete],
  ['路由重建', { refresh: [], rebuild: { success: false } }],
])('旧版令牌页建 Key 后%s失败，提示已保存并关闭创建表单', async (_, coverageRefresh) => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [connection] });
  addAccountToken.mockResolvedValue({ id: 2, success: true, committed: true, coverageRefresh });
  render(<MemoryRouter initialEntries={['/accounts?segment=tokens&accountId=1&create=1']}><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  fireEvent.click(await screen.findByRole('button', { name: '保存模型 Key' }));
  await screen.findByText(savedWarning);
  expect(screen.queryByText('模型 Key 已保存')).toBeNull();
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(addAccountToken).toHaveBeenCalledTimes(1);
});

const rebuildWarning = '模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key';
const rebuildFailed = {
  refreshedModels: true, rebuiltRoutes: false,
  coverageRefresh: { refresh: [{ accountId: 1, status: 'success' }], rebuild: { success: false, error: rebuildWarning } },
};
it.each([
  ['回执', false, { coverageRefresh: incomplete }, savedWarning],
  ['后台任务', true, { coverageRefresh: incomplete }, savedWarning],
  ['后台重建状态', true, { refreshedModels: true, rebuiltRoutes: false }, savedWarning],
  ['仅余额失败', true, { refreshedModels: true, rebuiltRoutes: true, coverageRefresh: {
    refresh: [{ accountId: 1, status: 'success' }], rebuild: null,
    balance: { success: false, error: '连接已保存，余额刷新失败，请检查余额查询权限' },
  } }, '连接已保存，余额刷新失败，请检查余额查询权限'],
  ['重建失败回执', false, rebuildFailed, rebuildWarning],
  ['后台重建失败', true, rebuildFailed, rebuildWarning],
  ['任务读取异常', true, null, '模型 Key 已保存，暂时无法确认刷新结果，请稍后检查模型和路由'],
] as const)('旧版新增连接从%s读取刷新结果，明确模型 Key 已保存且不重复创建', async (_, queued, result, warning) => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [] });
  addAccount.mockResolvedValue({ success: true, id: 1, queued, ...(queued ? { jobId: 'example-task' } : result) });
  if (result === null) getTask.mockRejectedValue(new Error('无法读取后台任务'));
  else getTask.mockResolvedValue({ task: { status: 'succeeded', result } });
  render(<MemoryRouter initialEntries={['/accounts?siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.change(await screen.findByLabelText('管理 Key'), { target: { value: 'sk-or-v1-example-management' } });
  fireEvent.click(screen.getByRole('button', { name: '验证管理 Key' }));
  const submit = screen.getByRole<HTMLButtonElement>('button', { name: '添加连接' });
  await waitFor(() => expect(submit.disabled).toBe(false));
  fireEvent.click(submit);
  await screen.findByText(warning);
  expect(screen.queryAllByText(/^模型 Key 已保存/)).toHaveLength(warning.startsWith('模型 Key 已保存') ? 1 : 0);
  expect(addAccount).toHaveBeenCalledTimes(1);
  expect(getTask).toHaveBeenCalledTimes(queued ? 1 : 0);
  expect(screen.queryByLabelText('管理 Key')).toBeNull();
});

it('旧版按需查看上游 Key，选中已有记录后只能粘贴，提交首次打开时的身份', async () => {
  getAccountsSnapshot.mockResolvedValue({ accounts: [connection], sites: [gateway] });
  const item = { ref: 'row', name: '开发', label: 'sk-or-v1-dev...001', limit: 0, remaining: 0, usage: 11, reset: 'weekly', local: null };
  manageOpenRouterKeys.mockResolvedValueOnce({ items: [item, { ...item, ref: 'mgr', name: '控制', currentManagement: true }] })
    .mockResolvedValueOnce({ item: { ...item, local: 'enabled' } });
  render(<MemoryRouter><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  const open = await screen.findByRole('button', { name: '管理上游 Key' });
  expect(manageOpenRouterKeys).not.toHaveBeenCalled();
  fireEvent.click(open);
  const panel = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  expect(await panel.findByText('开发')).toBeTruthy();
  expect(panel.getByText('当前管理 Key')).toBeTruthy();
  expect(panel.getAllByRole('button', { name: '删除上游 Key' })).toHaveLength(1);
  expect(panel.getAllByText('每周重置')).toHaveLength(2);
  fireEvent.click(panel.getByRole('button', { name: '在本地使用' }));
  fireEvent.change(panel.getByLabelText('完整模型 Key'), { target: { value: 'synthetic-value' } });
  fireEvent.click(panel.getByRole('button', { name: '保存到本地' }));
  expect(await panel.findByText('本地已启用')).toBeTruthy();
  expect(manageOpenRouterKeys.mock.calls[1]![0]).toEqual({
    action: 'use', token: 'synthetic-value', ref: 'row', accountId: 1, siteId: 1, expectedIdentityRevision: 6,
  });
  expect(addAccountToken).not.toHaveBeenCalled();
});

it('旧版普通站点不出现上游 Key 入口', async () => {
  getAccountsSnapshot.mockResolvedValue({ accounts: [{ ...connection, site: { ...gateway, platform: 'new-api' } }] });
  render(<MemoryRouter><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  await screen.findByText(/新增令牌会调用站点 API/);
  expect(screen.queryByRole('button', { name: '管理上游 Key' })).toBeNull();
});

const upstreamItem = { ref: 'one', name: '开发', label: 'sk-or-v1-dev...001', limit: 1, remaining: 1, usage: 0, local: 'enabled' };
const localRow = (name: string) => ({ id: 1, accountId: 1, site: gateway, name, enabled: false });

async function openUpstreamKeys(initialRead?: Promise<unknown>) {
  getAccountsSnapshot.mockResolvedValue({ accounts: [connection], sites: [gateway] });
  getAccountTokens.mockResolvedValue([{ ...localRow('原令牌'), enabled: true }]);
  manageOpenRouterKeys.mockResolvedValue({ items: [upstreamItem], localChanged: false });
  if (initialRead) manageOpenRouterKeys.mockReturnValueOnce(initialRead);
  render(<MemoryRouter><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  await screen.findByText('原令牌');
  getAccountTokens.mockClear();
  fireEvent.click(screen.getByRole('button', { name: '管理上游 Key' }));
  const panel = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  await panel.findByText(initialRead ? '正在读取上游 Key…' : '开发');
  expect(getAccountTokens).not.toHaveBeenCalled();
  return panel;
}

it('旧版在上游写入期间关闭弹窗仍会完成请求并刷新父页面', async () => {
  const panel = await openUpstreamKeys();
  const pending = deferred<unknown>();
  manageOpenRouterKeys.mockReturnValueOnce(pending.promise);
  fireEvent.click(panel.getByRole('button', { name: '停用上游' }));
  fireEvent.click(panel.getByRole('button', { name: '关闭弹框' }));
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(manageOpenRouterKeys.mock.calls.at(-1)?.[1]?.signal?.aborted).not.toBe(true);
  getAccountTokens.mockResolvedValue([localRow('关闭后读取的令牌')]);
  await act(async () => pending.resolve({ item: { ...upstreamItem, disabled: true }, localChanged: true }));
  expect(await screen.findByText('关闭后读取的令牌')).toBeTruthy();
  expect(manageOpenRouterKeys).toHaveBeenCalledTimes(2);
});

it.each(['新请求先返回', '旧请求先返回'])('旧版连续刷新本地令牌时，只有最新请求能更新列表与结束加载（%s）', async (order) => {
  const panel = await openUpstreamKeys();
  const first = deferred<unknown[]>();
  const second = deferred<unknown[]>();
  getAccountTokens.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
  manageOpenRouterKeys.mockResolvedValue({ items: [upstreamItem], localChanged: true });
  for (const n of [1, 2]) {
    fireEvent.click(panel.getByRole('button', { name: '刷新列表' }));
    await waitFor(() => expect(getAccountTokens).toHaveBeenCalledTimes(n));
  }
  const finishOld = () => act(async () => first.resolve([localRow('过时令牌')]));
  const finishNew = () => act(async () => second.resolve([localRow('最新令牌')]));
  if (order === '新请求先返回') {
    await finishNew();
    expect(screen.getByText('最新令牌')).toBeTruthy();
    await finishOld();
  } else {
    await finishOld();
    expect(screen.queryByText('过时令牌')).toBeNull();
    expect(screen.queryByText('原令牌')).toBeNull();
    expect(screen.queryByText('暂无令牌')).toBeNull();
    await finishNew();
  }
  expect(screen.getByText('最新令牌')).toBeTruthy();
  expect(screen.queryByText('过时令牌')).toBeNull();
});

it('旧版取消读取后重开只刷新一次本地令牌，迟到的清单不再触发刷新', async () => {
  const pending = deferred<unknown>();
  await openUpstreamKeys(pending.promise);
  fireEvent.keyDown(document, { key: 'Escape' });
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByRole('button', { name: '禁用' })).toBeTruthy();
  expect(manageOpenRouterKeys.mock.calls.at(-1)?.[1]?.signal.aborted).toBe(true);
  expect(getAccountTokens).not.toHaveBeenCalled();

  // 取消的请求仍未返回，但服务端已经停用本地令牌，重开时没有新的变更。
  getAccountTokens.mockResolvedValue([localRow('原令牌')]);
  manageOpenRouterKeys.mockResolvedValue({ items: [{ ...upstreamItem, local: 'disabled' }], localChanged: false });
  fireEvent.click(screen.getByRole('button', { name: '管理上游 Key' }));
  const reopened = within(await screen.findByRole('dialog', { name: '管理上游 Key' }));
  await reopened.findByText('本地已停用');
  expect(await screen.findByRole('button', { name: '启用' })).toBeTruthy();
  await act(async () => pending.resolve({ items: [upstreamItem], localChanged: true }));
  fireEvent.click(reopened.getByRole('button', { name: '刷新列表' }));
  await reopened.findByText('本地已停用');
  expect(getAccountTokens).toHaveBeenCalledTimes(1);
});
