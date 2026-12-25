// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import type { UpdateCenterStatus } from '../../../api';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import AboutPage from './AboutPage';

setupPageTests();

const STATUS = 'GET /api/update-center/status';
const status = (change: Partial<UpdateCenterStatus> = {}): UpdateCenterStatus => ({
  supported: true,
  mode: 'native',
  reason: null,
  currentVersion: '2.0.0',
  latestRelease: null,
  updateAction: null,
  installedVersions: [],
  updateState: 'idle',
  restartPending: false,
  canUpdate: false,
  canRollback: false,
  lastError: null,
  config: { enabled: true, autoCheck: true, channel: 'stable' },
  runningTask: null,
  ...change,
});
const release: UpdateCenterStatus['latestRelease'] = {
  source: 'github-release',
  rawVersion: '2.1.0',
  normalizedVersion: '2.1.0',
  tagName: 'v2.1.0',
  displayVersion: '2.1.0',
  url: null,
  publishedAt: null,
  assets: [],
};

it('显示当前版本，已经是最新时不提示更新', async () => {
  server.on({ [STATUS]: status() });
  renderPage(<AboutPage />);
  expect(await screen.findByText('2.0.0')).toBeTruthy();
  expect(screen.queryByText(/发现新版本/)).toBeNull();
  for (const name of ['更新中心', '文档', 'GitHub'])
    expect(screen.getByText(name).closest('a')?.href).toBeTruthy();
});

it('有新版本时可以直接去更新中心', async () => {
  server.on({ [STATUS]: status({ latestRelease: release, updateAction: 'upgrade', canUpdate: true }) });
  const view = renderPage(<AboutPage />, { path: '/about' });
  fireEvent.click(await screen.findByText('发现新版本 2.1.0'));
  expect(view.address()).toBe('/settings#update-center');
});

it('已经装好、等待重启时只提示重启', async () => {
  server.on({ [STATUS]: status({ latestRelease: release, updateAction: 'upgrade', restartPending: true }) });
  renderPage(<AboutPage />);
  expect(await screen.findByText('重启后更新')).toBeTruthy();
  expect(screen.queryByText(/发现新版本/)).toBeNull();
});

it('读不到版本时说明原因，可以重试', async () => {
  server.on({ [STATUS]: reply(500, { message: '暂时读不到版本' }) });
  renderPage(<AboutPage />);
  expect((await screen.findByRole('alert')).textContent).toContain('暂时读不到版本');
  server.on({ [STATUS]: status() });
  fireEvent.click(screen.getByRole('button', { name: '重试' }));
  expect(await screen.findByText('2.0.0')).toBeTruthy();
});
