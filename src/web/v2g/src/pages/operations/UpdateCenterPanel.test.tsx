// @vitest-environment jsdom
import { persistAuthSession } from '../../../../authSession';
import { deferred } from '../../../../test-utils/deferred';
import { subscribedId, taskFrame, taskStream } from '../../../../test-utils/taskEvents';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import type { UpdateCenterStatus } from '../../../../api';
import { invalidateDomains, subscribeDomains } from '@/app/domainResources';
import { renderPage, reply, server, setupPageTests, type ServedRequest } from '@/testing/page';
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
    'GET /api/trpc/updates.status': () => status,
    'GET /healthz': () => health,
    'POST /api/trpc/updates.check': () => status,
    'POST /api/trpc/updates.configure': ({ body }: { body: UpdateCenterStatus['config'] }) => {
      status = { ...status, config: body };
      return body;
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

  it.each(['idle', 'unsupported'] as const)('当前部署不能在应用内升级时说明原因，仍能手动检查更新（%s）', async updateState => {
    serve({
      supported: false, updateState, canUpdate: false, canRollback: false,
      reason: '应用内升级只支持 Linux', lastError: '应用内升级只支持 Linux',
    });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByRole('link', { name: '部署文档' })).toBeTruthy();
    // 同一个原因不再当成错误重复一遍。
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByRole('button', { name: '升级' })).toBeNull();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '检查更新' })); });
    expect(server.writes()).toEqual(['POST /api/trpc/updates.check']);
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
      expect(server.writes()).toEqual(['POST /api/trpc/updates.configure', 'POST /api/trpc/updates.check']),
    );
    expect(await screen.findByRole('button', { name: '检查更新' })).toBeTruthy();
  });

  it('换渠道后重新检查', async () => {
    renderPage(<UpdateCenterPanel />);
    fireEvent.click(await screen.findByRole('button', { name: '开发版' }));
    await waitFor(() => expect(server.requests('POST /api/trpc/updates.check')).toHaveLength(1));
    expect(server.requests('POST /api/trpc/updates.configure')[0]!.body).toMatchObject({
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

  const previous = { version: '1.4.1', current: false, previous: true };
  const rollback = async () => {
    fireEvent.click(await screen.findByRole('button', { name: '换回' }));
    const dialog = await screen.findByRole('dialog', { name: '换回 1.4.1' });
    fireEvent.click(within(dialog).getByRole('button', { name: '切换并重启' }));
  };
  const operations = [
    { path: 'POST /api/trpc/updates.submit', start: install, action: 'deploy', target: '2.1.0' },
    { path: 'POST /api/trpc/updates.submit', start: rollback, action: 'rollback', target: previous.version },
  ];
  const statusPath = 'GET /api/trpc/updates.status';
  const watchPath = 'GET /api/trpc/tasks.watch';
  const verify = () => screen.queryByRole('button', { name: '刷新核实' });
  const expectLocked = (locked: boolean) => {
    for (const name of ['检查更新', '升级', '换回']) expect(screen.getByRole('button', { name })).toHaveProperty('disabled', locked);
  };

  it.each(['healthy', 'rolled_back'] as const)('打开时为 %s，健康检查失败后可只读核实，确认就绪后才能切换', async updateState => {
    vi.useFakeTimers();
    serve({
      installedVersions: [previous], updateState, runtime: { taskId: 'previous' },
      lastError: updateState === 'rolled_back' ? '启动超时' : null,
    });
    server.on({ 'GET /healthz': reply(503) });
    await act(async () => { renderPage(<UpdateCenterPanel />); });
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(server.requests('GET /healthz')).toHaveLength(1);

    for (const next of [{ ...health, ready: false }, { ...health, version: '2.0.1' }, health]) {
      expect(screen.getByRole('button', { name: '检查更新' })).toHaveProperty('disabled', false);
      for (const name of ['升级', '换回']) expect(screen.getByRole('button', { name })).toHaveProperty('disabled', true);
      expect(screen.getByText('暂时无法确认当前版本是否就绪')).toBeTruthy();
      expect(screen.queryByText(/已经在运行|已经换回|暂时无法确认任务结果/)).toBeNull();
      const fresh = deferred<typeof health>();
      server.on({ 'GET /healthz': () => fresh.promise });
      fireEvent.click(verify()!);
      expectLocked(true);
      await act(async () => fresh.resolve(next));
    }
    expectLocked(false);
    expect(verify()).toBeNull();
    expect(screen.queryByText(/已经在运行/)).toBeNull();
    expect(server.requests(statusPath)).toHaveLength(4);
    expect(server.requests('GET /healthz')).toHaveLength(4);
    expect(server.writes()).toEqual([]);
  });

  it('重新读取状态时先取消又报错，可以继续只读核实，不能沿用上次的健康结果', async () => {
    serve({ installedVersions: [previous], updateState: 'healthy' });
    renderPage(<UpdateCenterPanel />);
    await current();
    server.on({ [statusPath]: () => { throw new DOMException('请求中止', 'AbortError'); } });
    await act(async () => invalidateDomains(['settings']));
    expectLocked(true);
    expect(verify()).toBeTruthy();
    server.on({ [statusPath]: reply(503) });
    await act(async () => { fireEvent.click(verify()!); });
    expectLocked(true);
    server.on({ [statusPath]: () => status });
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '重试' })); });
    expectLocked(false);
    expect(server.writes()).toEqual([]);
  });

  it('手动检查和随后的状态读取都失败时，仍能只读核实', async () => {
    serve({ installedVersions: [previous], updateState: 'healthy' });
    server.on({ 'GET /healthz': reply(503) });
    renderPage(<UpdateCenterPanel />);
    await current();
    server.on({
      'POST /api/trpc/updates.check': reply(503, { message: '检查新版本失败' }),
      [statusPath]: reply(503),
    });
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '检查更新' })); });
    expectLocked(true);
    expect(screen.getByRole('alert').textContent).toContain('检查新版本失败');
    expect(verify()).toBeTruthy();
    server.on({ [statusPath]: () => status, 'GET /healthz': () => health });
    await act(async () => { fireEvent.click(verify()!); });
    expectLocked(false);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.check']);
  });

  it.each(operations)('$action 受理后响应丢失，只读核实一次并跟踪运行任务', async ({ path, start, action, target }) => {
    serve({ installedVersions: [previous], updateState: 'healthy', runtime: { taskId: 'previous' } });
    const reading = deferred<UpdateCenterStatus>();
    const finish = deferred<Response>();
    const invalidated = vi.fn();
    onTestFinished(subscribeDomains(['tasks'], invalidated));
    server.on({
      [path]: () => {
        server.on({ [statusPath]: () => reading.promise });
        throw new TypeError('connection interrupted');
      },
      [watchPath]: () => finish.promise,
    });
    renderPage(<UpdateCenterPanel />);
    await start();
    await waitFor(() => expect(server.requests(statusPath)).toHaveLength(2));
    expectLocked(true);
    await act(async () => reading.resolve({ ...status, runningTask: { id: 'found', status: 'running' } }));
    expect(server.requests(watchPath).map(subscribedId)).toEqual(['found']);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(invalidated).not.toHaveBeenCalled();
    expectLocked(true);
    server.on({ [statusPath]: () => ({ ...status, updateState: 'failed', lastFinishedTask: {
      id: 'found', status: 'failed', error: '校验失败',
    } }) });
    await act(async () => finish.resolve(taskStream(taskFrame('found', { status: 'failed', error: '校验失败' }))));
    expect((await screen.findByRole('alert')).textContent).toBe('校验失败');
    expect(verify()).toBeTruthy();
    expectLocked(false);
    expect(server.writes()).toEqual([path]);
    expect(server.requests(path)[0]?.body).toEqual({ action, targetVersion: target });
    expect(server.requests(statusPath)).toHaveLength(3);
    expect(invalidated).toHaveBeenCalledOnce();
  });

  it.each(operations)('$action 回执丢失，核实无任务且无需重启后恢复操作，仍提醒结果未知', async ({ path, start }) => {
    serve({ installedVersions: [previous], updateState: 'healthy', runtime: { taskId: 'previous' } });
    server.on({ [path]: () => {
      server.on({ [statusPath]: reply(503) });
      throw new TypeError('connection interrupted');
    } });
    renderPage(<UpdateCenterPanel />);
    await start();
    await screen.findByRole('alert');
    expectLocked(true);
    server.on({ [statusPath]: () => { throw new DOMException('请求中止', 'AbortError'); } });
    await act(async () => { fireEvent.click(verify()!); });
    expectLocked(true);

    for (const [updateState, processHealth, locked] of [
      ['idle', null, false],
      ['failed', null, false],
      ['healthy', { ...health, ready: false }, true],
      ['healthy', health, false],
      ['rolled_back', { ...health, version: '2.0.1' }, true],
      ['rolled_back', health, false],
    ] as const) {
      const fresh = deferred<UpdateCenterStatus>();
      server.on({ [statusPath]: () => fresh.promise, 'GET /healthz': processHealth });
      fireEvent.click(verify()!);
      expectLocked(true);
      await act(async () => fresh.resolve({
        ...status, updateState, lastError: '无关检查错误',
        lastFinishedTask: { id: 'other', status: 'failed', error: '其他任务错误' },
      }));
      expectLocked(locked);
      expect(screen.getByText(/暂时无法确认任务结果/)).toBeTruthy();
      expect(screen.queryByText(/已经在运行|已经换回|其他任务错误|无关检查错误/)).toBeNull();
    }
    expect(server.requests(watchPath)).toHaveLength(0);
    expect(server.writes()).toEqual([path]);
  });

  it.each([null, { taskId: ' ', reused: false }, { taskId: 'wrong' }])(
    '无效回执不能沿用提交前的健康状态或推断已完成 %#',
    async receipt => {
      serve({ installedVersions: [previous], updateState: 'healthy', runtime: { taskId: 'old' } });
      server.on({
        'POST /api/trpc/updates.submit': () => {
          server.on({ [statusPath]: reply(503) });
          return receipt;
        },
      });
      renderPage(<UpdateCenterPanel />);
      await install();
      await waitFor(() => expect(server.requests(statusPath)).toHaveLength(2));
      expectLocked(true);
      expect(verify()).toBeTruthy();
      expect(server.requests(watchPath)).toHaveLength(0);
      status = { ...status, currentVersion: '2.1.0', runtime: { taskId: 'other' } };
      health.version = status.currentVersion;
      server.on({ [statusPath]: () => status });
      await act(async () => { fireEvent.click(verify()!); });
      expect(screen.queryByText(/已经在运行/)).toBeNull();
      expectLocked(false);
      expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
    },
  );

  it.each(['leave', 'session'])('提交期间退出或换身份，不用旧请求核实新会话（%s）', async reason => {
    const pending = deferred<Response>();
    server.on({ 'POST /api/trpc/updates.submit': () => pending.promise });
    const panel = renderPage(<UpdateCenterPanel />);
    await install();
    await waitFor(() => expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']));
    await act(async () => {
      if (reason === 'leave') panel.unmount();
      else persistAuthSession(undefined, 'replacement');
    });
    const reads = server.requests(statusPath).length;
    await act(async () => pending.reject(new TypeError('lost')));
    expect(verify()).toBeNull();
    expect(server.requests(statusPath)).toHaveLength(reads);
    expect(server.requests(watchPath)).toHaveLength(0);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

  describe.each(operations)('$action 拿到任务编号后断线，重连耗尽', ({ path, start, target }) => {
    beforeEach(async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      serve({ installedVersions: [previous] });
      const reading = deferred<Response>();
      server.on({
        [path]: () => {
          server.on({ [statusPath]: () => reading.promise });
          return { taskId: 'current', reused: false };
        },
        [watchPath]: () => taskStream(taskFrame('current', { status: 'running' }, ['准备切换'])),
      });
      renderPage(<UpdateCenterPanel />);
      await start();
      await screen.findByText('准备切换');
      expectLocked(true);
      await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
      expect(server.requests(watchPath)).toHaveLength(4);
      expect(verify()).toBeTruthy();
      expectLocked(true);
      await act(async () => reading.resolve(reply(503)));
      expect(screen.getByRole('alert')).toBeTruthy();
      expectLocked(true);
      status = { ...status, runtime: { taskId: null }, lastError: '无关检查错误' };
      server.on({ [statusPath]: () => status });
    });

    it('读取取消、任务仍在运行、切换或待重启时不能继续操作', async () => {
      server.on({ [statusPath]: () => { throw new DOMException('请求中止', 'AbortError'); } });
      await act(async () => { fireEvent.click(verify()!); });
      expectLocked(true);
      for (const change of [
        { runningTask: { id: 'current', status: 'running' } }, { restartPending: true },
        { updateState: 'staging' }, { updateState: 'switching' }, { updateState: 'restarting' },
      ]) {
        server.on({ [statusPath]: { ...status, ...change } });
        await act(async () => { fireEvent.click(verify()!); });
        expectLocked(true);
      }
      expect(server.writes()).toEqual([path]);
    });

    it.each(['failed', 'idle'] as const)('任务记录已过期，核实为 %s 后可以主动再次提交', async updateState => {
      const fresh = deferred<UpdateCenterStatus>();
      server.on({ [statusPath]: () => fresh.promise });
      fireEvent.click(verify()!);
      expectLocked(true);
      await act(async () => fresh.resolve({ ...status, updateState, lastFinishedTask: null }));
      expectLocked(false);
      expect(screen.getByText(/暂时无法确认任务结果，请刷新核实，勿重复提交/)).toBeTruthy();
      expect(screen.queryByText(/已经在运行|无关检查错误/)).toBeNull();
      expect(server.writes()).toEqual([path]);

      const next = deferred<Response>();
      server.on({
        [path]: () => next.promise,
        [watchPath]: taskStream(taskFrame('next', {}, ['新任务日志'])),
        [statusPath]: { ...status, updateState: 'healthy', runtime: { taskId: 'next' }, currentVersion: target },
      });
      health.version = target;
      await start();
      expect(screen.queryByText(/准备切换|暂时无法确认任务结果|无关检查错误/)).toBeNull();
      await act(async () => next.resolve(reply(200, { result: { data: { taskId: 'next', reused: false } } })));
      expect(await screen.findByText(`已经在运行 ${target}，请刷新页面`)).toBeTruthy();
      expect(screen.getByText('新任务日志')).toBeTruthy();
      expect(screen.queryByText(/准备切换|暂时无法确认任务结果/)).toBeNull();
      expect(server.writes()).toEqual([path, path]);
    });

    it('指针复原后只认同一任务的失败', async () => {
      status.updateState = 'failed';
      status.lastFinishedTask = { id: 'other', status: 'failed', error: '其他任务错误' };
      await act(async () => { fireEvent.click(verify()!); });
      expect(screen.queryByRole('alert')).toBeNull();
      expect(verify()).toBeTruthy();
      expectLocked(false);
      status.lastFinishedTask = { id: 'current', status: 'failed', error: '切换失败，已恢复原版本' };
      await act(async () => { fireEvent.click(verify()!); });
      expect(screen.queryByRole('alert')?.textContent).toBe('切换失败，已恢复原版本');
      expect(verify()).toBeNull();
      expectLocked(false);
      expect(server.requests(statusPath)).toHaveLength(4);
      expect(server.writes()).toEqual([path]);
    });
  });

  it.each(operations)('$action 复用了不同目标的任务，等实际进程健康后解除锁定，不误报成功', async ({ path, start }) => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    serve({ installedVersions: [previous], updateState: 'healthy', runtime: { taskId: 'previous' } });
    const fresh = deferred<UpdateCenterStatus>();
    server.on({
      [path]: () => {
        server.on({ [statusPath]: () => fresh.promise });
        return { taskId: 'shared', reused: true };
      },
      [watchPath]: taskStream(taskFrame('shared', { result: { targetVersion: '2.0.1' } }, ['已准备好'])),
    });
    renderPage(<UpdateCenterPanel />);
    await start();
    await screen.findByText('已准备好');
    expectLocked(true);
    status = { ...status, runtime: { taskId: 'shared' }, currentVersion: '2.0.1' };
    await act(async () => fresh.resolve(status));
    expectLocked(true);
    await act(async () => { await vi.advanceTimersByTimeAsync(71_000); });
    expectLocked(true);
    expect(verify()).toBeTruthy();
    health.version = '2.0.1';
    await act(async () => { fireEvent.click(verify()!); });
    expect(screen.queryByText(/已经在运行|正在切换到|重启比平时久/)).toBeNull();
    expectLocked(false);
    const reads = server.requests(statusPath).length;
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(server.requests(statusPath)).toHaveLength(reads);
    expect(server.writes()).toEqual([path]);
  });

  async function followNewTask() {
    serve({ installedVersions: [previous] });
    const second = deferred<Response>();
    server.on({
      'POST /api/trpc/updates.submit': () => {
        status = { ...status, runningTask: { id: 'new', status: 'running' }, runtime: { taskId: 'new' } };
        return { taskId: 'old', reused: false };
      },
      [watchPath]: (req: ServedRequest) => subscribedId(req) === 'old' ? taskStream(taskFrame('old')) : second.promise,
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    await waitFor(() => expect(server.requests(watchPath).map(subscribedId)).toEqual(['old', 'new']));
    expectLocked(true);
    return second;
  }

  it.each(['healthy', 'idle', 'rolled_back', 'failed'] as const)('另一标签页的新任务准备完成，核实为 %s 后不再锁定旧请求', async updateState => {
    const second = await followNewTask();
    status = { ...status, runningTask: null, updateState: 'healthy', restartPending: true };
    // 状态先于终态到达，不能回订旧任务或丢掉新任务的最后一批日志。
    await act(async () => invalidateDomains(['settings']));
    await act(async () => second.resolve(taskStream(taskFrame('new', {}, ['新任务已准备好']))));
    expect(screen.getByText('新任务已准备好')).toBeTruthy();
    expect(server.requests(watchPath).map(subscribedId)).toEqual(['old', 'new']);
    expectLocked(true);
    status = {
      ...status, updateState, restartPending: false, runtime: { taskId: 'new' },
      currentVersion: updateState === 'healthy' ? '2.1.0' : '2.0.0',
      lastError: updateState === 'failed' || updateState === 'rolled_back' ? '新任务启动失败' : null,
    };
    health.version = status.currentVersion;
    await act(async () => invalidateDomains(['settings']));
    expectLocked(false);
    expect(screen.queryByText(/已经在运行|正在切换到/)).toBeNull();
    expect(screen.getByText(/暂时无法确认任务结果/)).toBeTruthy();
    expect(verify()).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();

    status = { ...status, runtime: { taskId: 'old' }, updateState: 'healthy', currentVersion: '2.1.0', lastError: null };
    health.version = '2.1.0';
    await act(async () => { fireEvent.click(verify()!); });
    expect(screen.getByText('已经在运行 2.1.0，请刷新页面')).toBeTruthy();
    expect(verify()).toBeNull();
    expect(server.requests(watchPath).map(subscribedId)).toEqual(['old', 'new']);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

  it.each(['订阅', '上次完成记录'])('从%s得知新任务失败，仍可只读核实旧请求的失败原因', async source => {
    const second = await followNewTask();
    const failed = { id: 'new', status: 'failed', error: '新任务校验失败' };
    status = {
      ...status, runningTask: null, updateState: 'failed', runtime: { taskId: null },
      lastFinishedTask: source === '上次完成记录' ? failed : null,
    };
    await act(async () => second.resolve(taskStream(taskFrame('new', source === '订阅' ? failed : {}))));
    expectLocked(false);
    expect(verify()).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();

    status.lastFinishedTask = { id: 'old', status: 'failed', error: '旧任务切换失败' };
    await act(async () => { fireEvent.click(verify()!); });
    expect(screen.getByRole('alert').textContent).toBe('旧任务切换失败');
    expect(verify()).toBeNull();
    expect(server.requests(watchPath).map(subscribedId)).toEqual(['old', 'new']);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

  it('核实时晚到的旧响应不能覆盖新状态或让已确认的失败变成成功', async () => {
    serve({ installedVersions: [previous] });
    const stale = deferred<UpdateCenterStatus>();
    server.on({
      'POST /api/trpc/updates.submit': () => {
        server.on({ [statusPath]: () => stale.promise });
        return { taskId: 'current', reused: false };
      },
      [watchPath]: taskStream('data: {"type":"not_found","taskId":"current"}\n\n'),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    await screen.findByRole('button', { name: '刷新核实' });
    const previousStatus = { ...status, updateState: 'healthy' as const, currentVersion: '2.1.0', runtime: { taskId: 'current' } };
    health.version = previousStatus.currentVersion;
    server.on({ [statusPath]: { ...previousStatus, lastFinishedTask: { id: 'current', status: 'failed', error: '任务未能完成' } } });
    await act(async () => { fireEvent.click(verify()!); });
    await act(async () => stale.resolve(previousStatus));
    expect(screen.getByRole('alert').textContent).toBe('任务未能完成');
    expect(screen.queryByText(/已经在运行/)).toBeNull();
    expect(verify()).toBeNull();
    expectLocked(false);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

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
    expect(server.requests('GET /api/trpc/updates.status')).toHaveLength(2);
    expect(screen.getByText('开始下载')).toBeTruthy();
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '刷新核实' })); });
    expect(server.requests('GET /api/trpc/updates.status')).toHaveLength(3);
    expect(server.writes()).toEqual([]);
  });

  it('安装时显示实时日志，新版本运行起来以后提示刷新', async () => {
    server.on({
      'POST /api/trpc/updates.submit': () => {
        status = {
          ...status,
          currentVersion: '2.1.0',
          updateState: 'healthy', runtime: { taskId: 'task-1' },
          updateAction: null,
          canUpdate: false,
        };
        health = { ...health, version: '2.1.0' };
        return { taskId: 'task-1', reused: false };
      },
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1', {}, ['正在下载安装包'])),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect(await screen.findByText(/正在下载安装包/)).toBeTruthy();
    expect(await screen.findByText('已经在运行 2.1.0，请刷新页面')).toBeTruthy();
    expect(server.requests('POST /api/trpc/updates.submit')[0]!.body).toEqual({ action: 'deploy', targetVersion: '2.1.0' });
  });

  it('重启后任务丢失且持久化的是上一次升级，即使版本相同也只提示核实', async () => {
    server.on({
      'POST /api/trpc/updates.submit': () => {
        status = { ...status, updateState: 'healthy', runtime: { taskId: 'previous' }, currentVersion: '2.1.0' };
        health.version = '2.1.0';
        return { taskId: 'lost', reused: false };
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
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

  it.each(['healthy', 'rolled_back'] as const)('接手的任务准备完成，%s 记录属于其他任务或缺少编号时仍可核实', async updateState => {
    serve({ installedVersions: [previous], runningTask: { id: 'existing', status: 'running' } });
    server.on({ [watchPath]: () => {
      status = {
        ...status, runningTask: null, updateState, runtime: { taskId: 'other' }, lastError: '其他任务错误',
        lastFinishedTask: { id: 'other', status: 'failed', error: '其他任务失败' },
      };
      return taskStream(taskFrame('existing'));
    } });
    await act(async () => { renderPage(<UpdateCenterPanel />); });
    expectLocked(false);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByText(/暂时无法确认任务结果/)).toBeTruthy();

    status.runtime = {};
    await act(async () => { fireEvent.click(verify()!); });
    expectLocked(false);
    expect(screen.queryByText(/已经在运行|已经换回|其他任务/)).toBeNull();
    expect(verify()).toBeTruthy();

    status.runtime = { taskId: 'existing' };
    status.lastError = updateState === 'rolled_back' ? '启动超时' : null;
    await act(async () => { fireEvent.click(verify()!); });
    expect(verify()).toBeNull();
    expect(screen.queryByText(/已经在运行|其他任务/)).toBeNull();
    if (updateState === 'rolled_back') expect(screen.getByRole('alert').textContent).toContain('启动超时');
    expect(server.requests(watchPath).map(subscribedId)).toEqual(['existing']);
    expect(server.writes()).toEqual([]);
  });

  it('打开已有任务，准备完成后也要等实际进程就绪再允许切换', async () => {
    vi.useFakeTimers();
    serve({ installedVersions: [previous], runningTask: { id: 'existing', status: 'running' } });
    server.on({ [watchPath]: () => {
      status = { ...status, runningTask: null, updateState: 'healthy', currentVersion: '2.0.1', runtime: { taskId: 'existing' } };
      health = { ...health, version: status.currentVersion, ready: false };
      return taskStream(taskFrame('existing'));
    } });
    // 请求发出时定时器还没启动，等页面应用首个健康结果后再推进时钟。
    await act(async () => { renderPage(<UpdateCenterPanel />); });
    expect(screen.getByText('2.0.1')).toBeTruthy();
    expect(server.requests('GET /healthz')).toHaveLength(1);
    expectLocked(true);
    health.ready = true;
    await act(async () => { await vi.advanceTimersByTimeAsync(3_000); });
    expect(server.requests('GET /healthz')).toHaveLength(2);
    expectLocked(false);
    expect(screen.queryByText(/已经在运行/)).toBeNull();
    expect(server.requests(watchPath)).toHaveLength(1);
    expect(server.writes()).toEqual([]);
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
    expect(server.requests('GET /api/trpc/updates.status')).toHaveLength(2);
    expect(server.writes()).toEqual([]);
  });

  it('服务器不接受时说明原因，不会一直等重启', async () => {
    serve({ lastError: '无关检查错误' });
    server.on({ 'POST /api/trpc/updates.submit': reply(409, { message: '已有更新正在进行' }) });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect(await screen.findByText(/已有更新正在进行/)).toBeTruthy();
    expect(screen.queryByText('无关检查错误')).toBeNull();
    expect(screen.queryByText(/正在切换到/)).toBeNull();
    expect(verify()).toBeNull();
    expect(server.requests(statusPath)).toHaveLength(1);
    expect(server.writes()).toEqual(['POST /api/trpc/updates.submit']);
  });

  it('新版本没启动、自动换回旧版本后，不再提示正在切换，并显示原因', async () => {
    server.on({
      'POST /api/trpc/updates.submit': () => {
        status = { ...status, updateState: 'rolled_back', runtime: { taskId: 'task-1' }, lastError: '健康检查超时' };
        return { taskId: 'task-1', reused: false };
      },
      'GET /api/trpc/tasks.watch': taskStream(taskFrame('task-1')),
    });
    renderPage(<UpdateCenterPanel />);
    await install();
    expect((await screen.findByRole('alert')).textContent).toBe(
      '新版本没有启动成功，已经换回 2.0.0：健康检查超时',
    );
    expect(screen.queryByText(/正在切换到/)).toBeNull();
    expect(verify()).toBeNull();
  });

  it('上次换回过旧版本，再次安装时仍然提示正在切换', async () => {
    serve({ updateState: 'rolled_back', lastError: '健康检查超时' });
    server.on({
      'POST /api/trpc/updates.submit': () => {
        status = { ...status, runningTask: { id: 'task-1', status: 'running' } };
        return { taskId: 'task-1', reused: false };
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
    server.on({ 'POST /api/trpc/updates.submit': reply(500, { message: '切换失败' }) });
    renderPage(<UpdateCenterPanel />);
    expect(await screen.findByText('数据库版本不兼容')).toBeTruthy();
    const [previous, blocked] = screen.getAllByRole('button', { name: '换回' });
    expect(blocked).toHaveProperty('disabled', true);
    fireEvent.click(previous!);
    const dialog = await screen.findByRole('dialog', { name: '换回 1.4.1' });
    fireEvent.click(within(dialog).getByRole('button', { name: '切换并重启' }));
    await waitFor(() =>
      expect(server.requests('POST /api/trpc/updates.submit')[0]?.body).toEqual({ action: 'rollback', targetVersion: '1.4.1' }),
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
    const checks = server.requests('GET /api/trpc/updates.status').length;
    expect(checks).toBeGreaterThan(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(90_000); });
    expect(server.requests('GET /api/trpc/updates.status')).toHaveLength(checks);
    expect(screen.getByText(/重启比平时久/)).toBeTruthy();
  });
});
