// @vitest-environment jsdom
import { act } from 'react';
import { within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderPage, resizeViewport } from '../test-utils/renderer.js';
import { persistAuthSession } from '../authSession.js';
import Sites from './Sites.js';
import Accounts from './Accounts.js';

const shared = {
  id: 1, name: 'Shared', platform: 'claude', url: 'https://api.anthropic.com', status: 'active', oauthAccountCount: 1,
};
const regular = {
  id: 2, name: 'Panel', platform: 'new-api', url: 'https://ordinary.example.test', status: 'active', oauthAccountCount: 0,
  postRefreshProbeEnabled: true, postRefreshProbeScope: 'all',
};
const requests: { url: string; method: string; body?: unknown }[] = [];

beforeEach(() => {
  requests.length = 0;
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal('localStorage', window.sessionStorage);
  window.sessionStorage.clear();
  persistAuthSession(localStorage, 'fixture');
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET';
    requests.push({ url, method, body: init.body ? JSON.parse(String(init.body)) : undefined });
    if (url === '/api/sites') return Response.json([shared, regular]);
    if (url === '/api/sites/checkin-presets') return Response.json([]);
    if (url.startsWith('/api/accounts?')) return Response.json({
      accounts: [{ id: 7, siteId: 1, site: shared, apiToken: 'fixture', status: 'active', username: 'sample', credentialMode: 'apikey' }],
      sites: [shared],
    });
    if (url === '/api/accounts/7/models') return Response.json({ siteName: 'Shared', models: [{ name: 'demo', disabled: false }] });
    if (url.includes('/probe-stream')) return Response.json({ error: '站点已共享' }, { status: 409 });
    if (url.endsWith('-models')) return Response.json({ models: [] });
    return Response.json({ success: true, successIds: [2], failedItems: [] });
  }));
});

it.each([375, 1440])('宽度 %i 下共享站点仍能添加 Key，整站操作和全选仅作用于普通站点', async (width) => {
  await resizeViewport(width);
  const page = within(await renderPage(<Sites />, '/sites'));
  expect(page.getByText('共享站点，仅可单独管理连接')).toBeTruthy();
  expect(page.getAllByRole<HTMLButtonElement>('button', { name: '添加 Key' })[0].disabled).toBe(false);
  expect(page.getByRole<HTMLInputElement>('checkbox', { name: '选择站点 Shared' }).disabled).toBe(true);
  expect(page.getAllByRole<HTMLButtonElement>('button', { name: '编辑' })[0].disabled).toBe(true);
  expect(page.getAllByRole<HTMLButtonElement>('button', { name: '禁用' })[0].disabled).toBe(true);
  if (width === 1440) await act(async () => page.getByRole('row', { name: /Shared/ }).click());
  expect(page.queryByText('批量禁用')).toBeNull();
  await act(async () => page.getByRole(width === 375 ? 'button' : 'checkbox', { name: '全选可见项' }).click());
  expect(page.getByRole<HTMLInputElement>('checkbox', { name: '选择站点 Shared' }).checked).toBe(false);
  expect(page.getByRole<HTMLInputElement>('checkbox', { name: '选择站点 Panel' }).checked).toBe(true);
  await act(async () => page.getByRole('button', { name: '批量禁用' }).click());
  expect(requests.filter((r) => r.method === 'POST')).toEqual([{
    method: 'POST', url: '/api/sites/batch?scope=ordinary', body: { ids: [2], action: 'disable' },
  }]);
});

it('移动普通站点时跳过夹在中间的共享站点，保留其排序位置', async () => {
  await resizeViewport(1440);
  vi.mocked(fetch).mockResolvedValueOnce(Response.json([
    { ...regular, sortOrder: 10 },
    { ...shared, sortOrder: 20 },
    { ...regular, id: 3, name: 'Third', sortOrder: 30 },
  ]));
  const page = within(await renderPage(<Sites />, '/sites'));
  const actions = within(page.getByRole('row', { name: /Shared/ }));
  for (const name of ['置顶', '↑', '↓', '删除']) {
    expect(actions.getByRole<HTMLButtonElement>('button', { name }).disabled).toBe(true);
  }
  const panel = within(page.getByRole('row', { name: /Panel/ }));
  await act(async () => panel.getByRole('button', { name: '↓' }).click());
  expect(requests.filter((r) => r.method === 'PUT')).toEqual([
    { method: 'PUT', url: '/api/sites/3?scope=ordinary', body: { sortOrder: 10 } },
    { method: 'PUT', url: '/api/sites/2?scope=ordinary', body: { sortOrder: 30 } },
  ]);
});

it('仅授权站点虽不显示，排序也不得跨越无法保留的固定位置', async () => {
  await resizeViewport(1440);
  vi.mocked(fetch).mockResolvedValueOnce(Response.json([
    { ...regular, id: 1, sortOrder: 0 },
    { ...shared, id: 2, name: 'Codex', platform: 'codex', url: 'https://chatgpt.com/backend-api/codex', sortOrder: 0 },
    { ...regular, id: 3, name: 'Third', sortOrder: 0 },
  ]));
  const page = within(await renderPage(<Sites />, '/sites'));
  expect(page.queryByText('Codex')).toBeNull();
  const panel = within(page.getByRole('row', { name: /Panel/ }));
  await act(async () => panel.getByRole('button', { name: '↓' }).click());
  expect(requests.filter((r) => r.method === 'PUT')).toEqual([]);
});

it('旧站点默认关闭原始内容保留，勾选并保存后才提交', async () => {
  await resizeViewport(375);
  const page = within(await renderPage(<Sites />, '/sites'));
  await act(async () => page.getAllByRole('button', { name: '编辑' })[1].click());
  const modal = within(document.body);
  const toggle = modal.getByRole<HTMLInputElement>('checkbox', { name: /同协议时保留原始内容/ });
  expect(modal.getByText(/请求和响应.*上游模型名.*不补.*结束标记/)).toBeTruthy();
  expect(toggle.checked).toBe(false);
  await act(async () => toggle.click());
  expect(requests.some((r) => r.method === 'PUT')).toBe(false);
  await act(async () => modal.getByRole('button', { name: '保存修改' }).click());
  expect(requests.find((r) => r.method === 'PUT')?.body).toMatchObject({ preserveOriginalContent: true });
});

it('普通站点的探测保留模型范围并携带独立的站点范围', async () => {
  await resizeViewport(1440);
  const page = within(await renderPage(<Sites />, '/sites'));
  await act(async () => page.getAllByRole('button', { name: '编辑' })[1].click());
  await act(async () => within(document.body).getByRole('button', { name: '立即探测' }).click());
  const probe = requests.find(({ url }) => url.includes('/probe-stream'));
  expect(probe?.url).toBe('/api/sites/2/probe-stream?scope=all&siteScope=ordinary');
  expect(within(document.body).getAllByText('站点已共享').length).toBeGreaterThan(0);
});

it('在共享站点的普通连接中可以刷新模型，不能修改整站禁用清单', async () => {
  await resizeViewport(1440);
  const page = within(await renderPage(<Accounts />, '/accounts?segment=apikey'));
  await act(async () => page.getByRole('button', { name: '模型' }).click());
  const modal = within(document.body).getByRole('dialog');
  const content = within(modal);
  expect(content.getByText('共享站点不能在这里更改全站模型')).toBeTruthy();
  expect(content.getByRole<HTMLButtonElement>('button', { name: '保存' }).disabled).toBe(true);
  expect(content.getByRole<HTMLButtonElement>('button', { name: '刷新模型' }).disabled).toBe(false);
  expect(content.getByRole<HTMLInputElement>('checkbox', { name: /demo/ }).disabled).toBe(true);
  expect(content.getByRole<HTMLButtonElement>('button', { name: '全部禁用' }).disabled).toBe(true);
});
