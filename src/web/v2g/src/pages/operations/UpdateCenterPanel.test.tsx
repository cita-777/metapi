// @vitest-environment jsdom
import { taskFrame, taskStream } from '../../../../test-utils/taskEvents';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { UpdateCenterStatus } from '../../../../api';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { UpdateCenterPanel } from './UpdateCenterPanel';

setupPageTests();

const latestRelease: NonNullable<UpdateCenterStatus['latestRelease']> = {
  source: 'github-release',
  rawVersion: '2.1.0',
  normalizedVersion: '2.1.0',
  tagName: 'v2.1.0',
  displayVersion: '2.1.0',
  url: 'https://releases.example.test/2.1.0',
  publishedAt: '2026-01-02T00:00:00.000Z',
  assets: [],
};
let status: UpdateCenterStatus;
let health: { status: string; ready: boolean; version: string };

function serve(change: Partial<UpdateCenterStatus> = {}) {
  status = {
    supported: true,
    mode: 'native',
    reason: null,
    currentVersion: '2.0.0',
    latestRelease,
    updateAction: 'upgrade',
    installedVersions: [],
    updateState: 'idle',
    restartPending: false,
    canUpdate: true,
    canRollback: true,
    lastError: null,
    config: { enabled: true, autoCheck: true, channel: 'stable' },
    runningTask: null,
    ...change,
  };
  health = { status: 'ok', ready: true, version: status.currentVersion };
  server.on({
    'GET /api/update-center/status': () => status,
    'GET /healthz': () => health,
    'POST /api/update-center/check': { success: true },
    'PUT /api/update-center/config': ({ body }: { body: UpdateCenterStatus['config'] }) => {
      status = { ...status, config: body };
      return { success: true };
    },
  });
}

const current = () => screen.findByRole('region', { name: '当前版本' });

beforeEach(() => serve());

describe('版本状态', () => {
  it('有新版本时写明版本，并链接到更新说明', async () => {
    renderPage(<UpdateCenterPanel />);
    const panel = within(await current());
    expect(panel.getByText('有新版本 2.1.0')).toBeTruthy();
    expect(panel.getByRole('link', { name: '更新说明' }).getAttribute('href')).toBe(latestRelease.url);
    expect(panel.getByRole('button', { name: '升级' })).toBeTruthy();
  });

  it.each<[string, Partial<UpdateCenterStatus>, string]>([
    ['已经是最新', { updateAction: null, canUpdate: false }, '已经是最新版本'],
    ['还没检查过', { latestRelease: null, updateAction: null, canUpdate: false }, '还没有检查过新版本'],
    ['有新版本但不能装', { canUpdate: false, updateBlockedReason: '磁盘空间不足' }, '有新版本 2.1.0，磁盘空间不足'],
  ])('%s', async (_, change, text) => {
    serve(change);
    renderPage(<UpdateCenterPanel />);
    const panel = within(await current());
    expect(panel.getByText(text)).toBeTruthy();
    expect(panel.queryByRole('button', { name: '升级' })).toBeNull();
  });

  it('当前部署不能在应用内升级时说明原因，并指向部署文档', async () => {
    serve({ supported: false, reason: '应用内升级只支持 Linux', lastError: '应用内升级只支持 Linux', canUpdate: false });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByRole('link', { name: '部署文档' })).toBeTruthy();
    // 同一个原因不再当成错误重复一遍。
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('英文界面里，原因带标点时说明仍是英文', async () => {
    localStorage.setItem('app_language', 'en');
    serve({ supported: false, reason: '目录没有持久化。请挂载这个目录，再重启', lastError: null, canUpdate: false });
    renderPage(<UpdateCenterPanel />);
    const guide = await screen.findByRole('link', { name: 'deployment guide' });
    expect(guide.parentElement?.textContent).toMatch(/^This deployment can't be upgraded in the app: 目录没有持久化.*Follow the.*to update\.$/);
  });

  it.each<[string, Partial<UpdateCenterStatus>, string]>([
    ['更新失败', { updateState: 'failed', lastError: '下载中断' }, '下载中断'],
    [
      '新版本没启动、自动换回旧版本',
      { updateState: 'rolled_back', lastError: '健康检查超时' },
      '新版本没有启动成功，已经换回 2.0.0：健康检查超时',
    ],
    [
      '只有上一次任务记下了原因',
      { lastFinishedTask: { id: 't', status: 'failed', error: '校验没有通过' } },
      '校验没有通过',
    ],
  ])('%s时显示原因', async (_, change, text) => {
    serve(change);
    renderPage(<UpdateCenterPanel />);
    expect((await screen.findByRole('alert')).textContent).toBe(text);
  });

  it('没有启用时只留开关；打开后立即检查一次', async () => {
    serve({ config: { enabled: false, autoCheck: false, channel: 'stable' }, updateAction: null, canUpdate: false });
    renderPage(<UpdateCenterPanel />);
    const toggle = await screen.findByRole('switch', { name: '启用更新中心' });
    expect(screen.queryByRole('button', { name: '检查更新' })).toBeNull();
    fireEvent.click(toggle);
    await waitFor(() =>
      expect(server.writes()).toEqual(['PUT /api/update-center/config', 'POST /api/update-center/check']),
    );
    expect(await screen.findByRole('button', { name: '检查更新' })).toBeTruthy();
  });

  it('换渠道后重新检查', async () => {
    renderPage(<UpdateCenterPanel />);
    fireEvent.click(await screen.findByRole('button', { name: '开发版' }));
    await waitFor(() => expect(server.requests('POST /api/update-center/check')).toHaveLength(1));
    expect(server.requests('PUT /api/update-center/config')[0]!.body).toMatchObject({
      enabled: true,
      channel: 'development',
    });
  });
});

describe('安装和换回', () => {
  const install = async () => {
    fireEvent.click(await screen.findByRole('button', { name: '升级' }));
    const dialog = await screen.findByRole('dialog', { name: '升级到 2.1.0' });
    expect(dialog.textContent).toContain('重启服务');
    fireEvent.click(within(dialog).getByRole('button', { name: '开始安装' }));
  };

  it('晚连接提示历史日志不完整，并显示后续日志', async () => {
    serve({ runningTask: { id: 'task-1', status: 'running' }, updateState: 'downloading' });
    server.on({
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1', { status: 'running' }, ['正在下载安装包'], 6)),
    });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByText('正在下载安装包')).toBeTruthy();
    expect(screen.getByText('较早的日志已清除，仅显示最近的记录')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(server.writes()).toEqual([]);
  });

  it('断流重连耗尽后保留日志，按需核实，不轮询或重发安装', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    serve({ runningTask: { id: 'task-1', status: 'running' }, updateState: 'downloading' });
    server.on({
      'GET /api/trpc/tasks.watch': () => taskStream(taskFrame('task-1', { status: 'running' }, ['开始下载'])),
    });
    renderPage(<UpdateCenterPanel />);
    await screen.findByText('开始下载');
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(4);
    expect(server.requests('GET /api/update-center/status')).toHaveLength(2);
    expect(screen.getByText('开始下载')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '刷新核实' }));
    expect(server.requests('GET /api/update-center/status')).toHaveLength(3);
    expect(server.writes()).toEqual([]);
  });

  it('安装时显示实时日志，新版本运行起来以后提示刷新', async () => {
    server.on({
      'POST /api/update-center/deploy': () => {
        status = {
          ...status,
          currentVersion: '2.1.0',
          updateState: 'healthy', runtime: { taskId: 'task-1' },
          updateAction: null,
          canUpdate: false,
        };
        health = { ...health, version: '2.1.0' };
        return { success: true, task: { id: 'task-1' } };
      },
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1', {}, ['正在下载安装包'])),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect(await screen.findByText(/正在下载安装包/)).toBeTruthy();
    expect(await screen.findByText('已经在运行 2.1.0，请刷新页面')).toBeTruthy();
    expect(server.requests('POST /api/update-center/deploy')[0]!.body).toEqual({ targetVersion: '2.1.0' });
  });

  it('重启后任务丢失且持久化的是上一次升级，即使版本相同也只提示核实', async () => {
    server.on({
      'POST /api/update-center/deploy': () => {
        status = { ...status, updateState: 'healthy', runtime: { taskId: 'previous' }, currentVersion: '2.1.0' };
        health.version = '2.1.0';
        return { success: true, task: { id: 'lost' } };
      },
      'GET /api/trpc/tasks.watch': taskStream('data: {"type":"not_found","taskId":"lost"}\n\n'),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    const verify = await screen.findByRole('button', { name: '刷新核实' });
    await screen.findByText('2.1.0');
    expect(screen.queryByText(/已经在运行/)).toBeNull();
    status.runtime = { taskId: 'lost' };
    health.ready = false;
    fireEvent.click(verify);
    await waitFor(() => expect(server.requests('GET /healthz')).toHaveLength(2));
    expect(screen.queryByText(/已经在运行/)).toBeNull();
    health.ready = true;
    fireEvent.click(verify);
    expect(await screen.findByText('已经在运行 2.1.0，请刷新页面')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/update-center/deploy']);
  });

  it('打开已有任务后重启查无记录，状态刷新不能清掉待核实提示', async () => {
    serve({ runningTask: { id: 'lost', status: 'running' }, updateState: 'downloading' });
    server.on({ 'GET /api/trpc/tasks.watch': () => {
      status = { ...status, runningTask: null, updateState: 'idle' };
      return taskStream('data: {"type":"not_found","taskId":"lost"}\n\n');
    } });
    renderPage(<UpdateCenterPanel />);
    await screen.findByText('有新版本 2.1.0');
    expect(screen.getByRole('button', { name: '刷新核实' })).toBeTruthy();
    expect(server.requests('GET /api/update-center/status')).toHaveLength(2);
    expect(server.writes()).toEqual([]);
  });

  it('服务器不接受时说明原因，不会一直等重启', async () => {
    server.on({ 'POST /api/update-center/deploy': reply(409, { message: '已有更新正在进行' }) });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect((await screen.findByRole('alert')).textContent).toContain('已有更新正在进行');
    expect(screen.queryByText(/正在切换到/)).toBeNull();
  });

  it('新版本没启动、自动换回旧版本后，不再提示正在切换，并显示原因', async () => {
    server.on({
      'POST /api/update-center/deploy': () => {
        status = { ...status, updateState: 'rolled_back', runtime: { taskId: 'task-1' }, lastError: '健康检查超时' };
        return { success: true, task: { id: 'task-1' } };
      },
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1')),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect((await screen.findByRole('alert')).textContent).toBe(
      '新版本没有启动成功，已经换回 2.0.0：健康检查超时',
    );
    expect(screen.queryByText(/正在切换到/)).toBeNull();
  });

  it('上次换回过旧版本，再次安装时仍然提示正在切换', async () => {
    serve({ updateState: 'rolled_back', lastError: '健康检查超时' });
    server.on({
      'POST /api/update-center/deploy': () => {
        status = { ...status, runningTask: { id: 'task-1', status: 'running' } };
        return { success: true, task: { id: 'task-1' } };
      },
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1', { status: 'running' })),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    await waitFor(() => expect(screen.getByRole('button', { name: '检查更新' })).toHaveProperty('disabled', true));
    expect(await screen.findByText(/正在切换到 2\.1\.0/)).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('可以换回已安装的旧版本；不能换回的写明原因', async () => {
    serve({
      installedVersions: [
        { version: '2.0.0', current: true, previous: false },
        { version: '1.4.1', current: false, previous: true },
        { version: '1.3.0', current: false, previous: false, switchBlockedReason: '数据库版本不兼容' },
      ] as UpdateCenterStatus['installedVersions'],
    });
    server.on({ 'POST /api/update-center/rollback': reply(500, { message: '切换失败' }) });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByText('数据库版本不兼容')).toBeTruthy();
    const [previous, blocked] = screen.getAllByRole('button', { name: '换回' });
    expect(blocked).toHaveProperty('disabled', true);
    fireEvent.click(previous!);
    const dialog = await screen.findByRole('dialog', { name: '换回 1.4.1' });
    fireEvent.click(within(dialog).getByRole('button', { name: '切换并重启' }));
    await waitFor(() =>
      expect(server.requests('POST /api/update-center/rollback')[0]?.body).toEqual({ targetVersion: '1.4.1' }),
    );
    expect((await screen.findByRole('alert')).textContent).toContain('切换失败');
  });

  it('重启太久时提醒去看服务有没有起来，期间不能再操作', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    serve({ updateState: 'restarting', restartPending: true, canUpdate: false });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByRole('button', { name: '检查更新' })).toHaveProperty('disabled', true);
    expect(screen.queryByText(/重启比平时久/)).toBeNull();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(71_000);
    });
    const checks = server.requests('GET /api/update-center/status').length;
    expect(checks).toBeGreaterThan(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(90_000); });
    expect(server.requests('GET /api/update-center/status')).toHaveLength(checks);
    expect(screen.getByText(/重启比平时久/)).toBeTruthy();
  });
});
