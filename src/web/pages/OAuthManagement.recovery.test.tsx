// @vitest-environment jsdom
import { act } from 'react';
import { within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderPage, resizeViewport } from '../test-utils/renderer.js';
import OAuthManagement from './OAuthManagement.js';

const api = vi.hoisted(() => ({
  getOAuthProviders: vi.fn(),
  getOAuthConnections: vi.fn(),
  getManagementSites: vi.fn(),
  updateManagementSite: vi.fn(),
  updateManagementAccount: vi.fn(),
}));
vi.mock('../api.js', () => ({ api }));

beforeEach(() => {
  vi.resetAllMocks();
  api.getOAuthProviders.mockResolvedValue({ providers: [] });
  api.getOAuthConnections.mockResolvedValue({ items: [], total: 0 });
  api.getManagementSites.mockResolvedValue([]);
});

it('未绑定账号也能确认启用授权站点，失败后可重新提交', async () => {
  const host = { id: 8, name: '内置站', platform: 'codex', status: 'disabled', oauthProvider: 'codex', accountCount: 0 };
  api.getManagementSites.mockResolvedValueOnce([host, { ...host, id: 9, oauthProvider: null }]);
  api.updateManagementSite.mockRejectedValueOnce(new Error('站点已变更')).mockResolvedValueOnce({ success: true, id: 8 });
  const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true);
  try {
    const page = within(await renderPage(<OAuthManagement />, '/oauth'));
    const enable = page.getByRole('button', { name: '启用站点 内置站' });
    await act(async () => enable.click());
    expect(api.updateManagementSite).not.toHaveBeenCalled();
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('已停用的账号需单独启用'));
    await act(async () => enable.click());
    expect(page.getByText('站点已变更')).toBeTruthy();
    await act(async () => enable.click());
    expect(api.updateManagementSite).toHaveBeenLastCalledWith(8, { status: 'active' }, expect.any(Object), 'oauth');
    expect(api.updateManagementAccount).not.toHaveBeenCalled();
    expect(page.queryByRole('button', { name: '启用站点 内置站' })).toBeNull();
    expect(api.getOAuthConnections).toHaveBeenCalledTimes(2);
  } finally {
    confirm.mockRestore();
  }
});

it.each([375, 1440])('宽度 %i 下只允许单独恢复站点已启用的停用账号', async (width) => {
  const connection = (id: number, status: string, siteStatus: string) => ({
    accountId: id, siteId: id, accountStatus: status, provider: 'codex', site: { id, name: '订阅站', status: siteStatus },
    username: `account-${id}`, modelCount: 1, modelsPreview: [], status: 'abnormal',
  });
  api.getOAuthConnections.mockResolvedValueOnce({ items: [
    connection(1, 'disabled', 'active'), connection(2, 'active', 'active'),
    connection(3, 'disabled', 'disabled'), connection(4, 'expired', 'active'),
  ], total: 4 });
  api.updateManagementAccount.mockResolvedValue({ success: true, id: 1 });
  const page = within(await renderPage(<OAuthManagement />, '/oauth'));
  await resizeViewport(width);
  await act(async () => page.getByRole('button', { name: '启用账号' }).click());
  expect(api.updateManagementAccount).toHaveBeenCalledTimes(1);
  expect(api.updateManagementAccount).toHaveBeenCalledWith(1, { status: 'active' });
  expect(api.updateManagementSite).not.toHaveBeenCalled();
  expect(page.queryByRole('button', { name: '启用账号' })).toBeNull();
});
