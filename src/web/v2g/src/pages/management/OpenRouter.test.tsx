// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { chooseFromMenu, chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site, token } from '@/testing/records';
import SitesPage from '../SitesPage';
import TokensPage from '../TokensPage';
import './SiteEditor';
import './ConnectionEditor';
import './TokenEditor';

setupPageTests();

const gateway = site({ name: 'OpenRouter', platform: 'openrouter', connectionModes: ['apikey', 'session'] });
const notice = '保存后会在你的 OpenRouter 账号中新建一个模型 Key';

it('选择 OpenRouter 预设后自动填写完整地址', async () => {
  server.on({ 'GET /api/sites': [], 'GET /api/accounts': { accounts: [] } });
  renderPage(<SitesPage />, { path: '/sites?create=1' });
  await screen.findByRole('dialog', { name: '添加站点' });
  const service = screen.getByRole('combobox', { name: '常用服务' });
  fireEvent.keyDown(service, { key: 'ArrowDown' });
  fireEvent.change(service, { target: { value: 'OpenRouter' } });
  await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
  fireEvent.keyDown(service, { key: 'Enter' });
  expect(screen.getByLabelText<HTMLInputElement>('站点地址').value).toBe('https://openrouter.ai/api/v1');
  expect(screen.getByLabelText<HTMLInputElement>('站点名称').value).toBe('OpenRouter');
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
    'GET /api/account-tokens': [token({ site: gateway, name: 'metapi' })],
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
    'POST /api/accounts': { success: true, id: 2, identityRevision: 1 },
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
  expect(body.autoCreateModelKey).toBe(create);
  expect(body.limitUsd).toBe(create ? 1.25 : undefined);
  expect(Boolean(body.creationId)).toBe(create);
});

it('没有模型 Key 时可以从连接入口新建或粘贴，限额不用面板的额度单位', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session', hasModelKey: false })] },
    'GET /api/account-tokens': [],
    'POST /api/account-tokens': { success: true, id: 3, revision: 1, accountId: 1 },
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  expect(await dialog.findByText(notice)).toBeTruthy();
  await chooseOption('创建方式', '填写已有令牌');
  expect(dialog.getByLabelText('完整令牌')).toBeTruthy();
  expect(dialog.queryByText(notice)).toBeNull();
  await chooseOption('创建方式', '在站点上创建');
  fireEvent.change(dialog.getByRole('spinbutton', { name: /^消费限额/ }), { target: { value: '0.1' } });
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  await waitFor(() => expect(server.requests('POST /api/account-tokens')).toHaveLength(1));
  const body = server.requests('POST /api/account-tokens')[0]!.body as Record<string, unknown>;
  expect(body.limitUsd).toBe(0.1);
  expect(body.remainQuota).toBeUndefined();
  expect(body.creationId).toBeTruthy();
});

it('网关返回 502 时提示先核对上游，不自动重复提交', async () => {
  server.on({
    'GET /api/accounts': { accounts: [account({ site: gateway, credentialMode: 'session' })] },
    'GET /api/account-tokens': [],
    'POST /api/account-tokens': reply(502, { message: 'Bad gateway' }),
  });
  renderPage(<TokensPage />, { path: '/tokens?accountId=1&create=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '创建令牌' }));
  await dialog.findByText(notice);
  fireEvent.click(dialog.getByRole('button', { name: '创建令牌' }));
  expect((await screen.findByRole('alert')).textContent).toContain('可能已创建，请先到 OpenRouter 核对');
  expect(server.requests('POST /api/account-tokens')).toHaveLength(1);
});
