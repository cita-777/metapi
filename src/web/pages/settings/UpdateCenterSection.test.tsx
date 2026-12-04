import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';
import { ToastProvider } from '../../components/Toast.js';

import UpdateCenterSection from './UpdateCenterSection.js';
import ModernSelect from '../../components/ModernSelect.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getUpdateCenterStatus: vi.fn(),
    saveUpdateCenterConfig: vi.fn(),
    checkUpdateCenter: vi.fn(),
    deployUpdateCenter: vi.fn(),
    rollbackUpdateCenter: vi.fn(),
    streamUpdateCenterTaskLogs: vi.fn(),
    getTask: vi.fn(),
  },
}));

vi.mock('../../api.js', () => ({ api: apiMock }));

function collectText(node: ReactTestInstance): string {
  return (node.children || []).map((child) => typeof child === 'string' ? child : collectText(child)).join('');
}

const baseStatus = {
  supported: true,
  mode: 'local-bundle',
  reason: null,
  currentVersion: '1.2.3',
  latestRelease: {
    source: 'github-release',
    rawVersion: 'v1.3.0',
    normalizedVersion: '1.3.0',
    tagName: 'v1.3.0',
    displayVersion: '1.3.0',
    url: null,
    publishedAt: null,
    assets: [],
  },
  installedVersions: [
    { version: '1.2.3', current: true, previous: false },
    { version: '1.1.0', current: false, previous: true },
  ],
  updateState: 'healthy',
  restartPending: false,
  canUpdate: true,
  canRollback: true,
  lastError: null,
  config: { enabled: true, channel: 'stable', autoCheck: false },
};

describe('UpdateCenterSection', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.getUpdateCenterStatus.mockResolvedValue(baseStatus);
    apiMock.checkUpdateCenter.mockResolvedValue(baseStatus);
    apiMock.saveUpdateCenterConfig.mockResolvedValue({ config: baseStatus.config });
    apiMock.deployUpdateCenter.mockResolvedValue({ task: { id: 'task-1' } });
    apiMock.rollbackUpdateCenter.mockResolvedValue({ task: { id: 'task-2' } });
    apiMock.streamUpdateCenterTaskLogs.mockResolvedValue(undefined);
  });

  afterEach(() => vi.clearAllMocks());

  it('renders capability, release and local version history', async () => {
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const text = collectText(root.root);
      expect(text).toContain('支持一键升级');
      expect(text).toContain('1.3.0');
      expect(text).toContain('已安装版本');
      expect(text).toContain('1.1.0');
      expect(text).not.toContain('Helm');
      expect(text).not.toContain('local-bundle');
      expect(text).toContain('任务日志暂无任务');
      expect(root.root.findAllByType('select')).toHaveLength(0);
      expect(root.root.findByType(ModernSelect).props['aria-label']).toBe('更新通道');
    } finally {
      root?.unmount();
    }
  });

  it('saves the selected channel without installing and refreshes the channel candidate', async () => {
    let root!: ReactTestRenderer;
    const development = { ...baseStatus, config: { ...baseStatus.config, channel: 'development' }, latestRelease: null, canUpdate: false };
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { root.root.findByType(ModernSelect).props.onChange('development'); });
      expect(collectText(root.root)).toContain('请先保存所选通道');
      apiMock.saveUpdateCenterConfig.mockResolvedValue({ config: development.config });
      apiMock.getUpdateCenterStatus.mockResolvedValue(development);
      await act(async () => { await root.root.findAllByType('button').find((button) => collectText(button) === '保存设置')?.props.onClick(); });
      expect(apiMock.saveUpdateCenterConfig).toHaveBeenCalledWith(development.config);
      expect(apiMock.deployUpdateCenter).not.toHaveBeenCalled();
      expect(collectText(root.root)).toContain('开发通道最新 Release');
    } finally { root?.unmount(); }
  });

  it.each(['save', 'read'])('marks unknown only when the post-save status read fails: %s', async (failure) => {
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      if (failure === 'save') apiMock.saveUpdateCenterConfig.mockRejectedValueOnce(new Error('save failed'));
      else apiMock.getUpdateCenterStatus.mockRejectedValueOnce(new Error('read failed'));
      await act(async () => {
        await root.root.findAllByType('button').find((button) => collectText(button) === '保存设置')!.props.onClick();
      });
      const piState = () => root.root.findByProps({ className: 'pi-status' }).props['data-pi-state'];
      expect(piState()).toBe(failure === 'read' ? 'unknown' : 'idle');
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(failure === 'read' ? 2 : 1);
      await act(async () => {
        await root.root.findAllByType('button').find((button) => collectText(button) === '检查更新')!.props.onClick();
      });
      expect(piState()).toBe('idle');
    } finally { act(() => root?.unmount()); }
  });

  it('retains completion for a real update task even when the stream has no log entries', async () => {
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      expect(collectText(root.root)).toContain('任务日志暂无任务');
      const updateButton = root.root.findAllByType('button').find((button) => collectText(button) === '一键升级');
      await act(async () => { await updateButton?.props.onClick(); });
      expect(apiMock.deployUpdateCenter).toHaveBeenCalledWith({ targetVersion: '1.3.0' });
      expect(collectText(root.root)).toContain('任务日志已完成');
    } finally { root?.unmount(); }
  });

  it('shows completion after reload when runtime history identifies a finished task', async () => {
    apiMock.getUpdateCenterStatus.mockResolvedValue({ ...baseStatus, runtime: { taskId: 'previous-update' } });
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      expect(collectText(root.root)).toContain('任务日志已完成');
    } finally { root?.unmount(); }
  });

  it.each([
    ['release check failed before any installation', { lastError: 'Release 检查失败' }, '暂无任务'],
    ['unsupported runtime without task history', { updateState: 'unsupported', supported: false, lastError: '当前运行环境暂不支持' }, '暂无任务'],
    ['task failed before the runtime state changed', { lastFinishedTask: { id: 'failed-update', status: 'failed' } }, '失败'],
    ['queued task before the runtime state changed', { runningTask: { id: 'queued-update', status: 'pending' } }, '排队中'],
    ['running task with an older healthy runtime', { runningTask: { id: 'new-update', status: 'running' }, runtime: { taskId: 'previous-update' } }, '执行中'],
    ['running task with matching download progress', { updateState: 'downloading', runningTask: { id: 'new-update', status: 'running' }, runtime: { taskId: 'new-update' } }, '下载中'],
    ['finished task without persisted runtime progress', { updateState: 'idle', lastFinishedTask: { id: 'finished-update', status: 'succeeded' } }, '已完成'],
    ['runtime rolled back after restart', { updateState: 'rolled_back' }, '已回滚'],
  ])('renders %s independently of general runtime health', async (_case, overrides, expectedLabel) => {
    apiMock.getUpdateCenterStatus.mockResolvedValue({ ...baseStatus, ...overrides });
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      expect(collectText(root.root)).toContain(`任务日志${expectedLabel}`);
    } finally { root?.unmount(); }
  });

  it('offers an explicit switch to a lower stable version and explains incompatible installed versions', async () => {
    apiMock.getUpdateCenterStatus.mockResolvedValue({ ...baseStatus, currentVersion: '1.4.1-dev.2', currentChannel: 'development', updateAction: 'switch',
      latestRelease: { ...baseStatus.latestRelease, normalizedVersion: '1.4.0', tagName: 'v1.4.0', displayVersion: '1.4.0' },
      installedVersions: [{ version: '1.3.0', current: false, previous: true, switchBlockedReason: '数据库结构不兼容' }],
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      const switchButton = root.root.findAllByType('button').find((button) => collectText(button) === '切回正式版');
      expect(switchButton?.props.disabled).toBe(false);
      expect(collectText(root.root)).toContain('数据库结构不兼容');
      expect(root.root.findAllByType('button').find((button) => collectText(button) === '回滚')?.props.disabled).toBe(true);
      await act(async () => { await switchButton?.props.onClick(); });
      expect(apiMock.deployUpdateCenter).toHaveBeenCalledWith({ targetVersion: '1.4.0' });
    } finally { root?.unmount(); }
  });

  it('ignores an older channel check that finishes while the new channel is being saved', async () => {
    let root!: ReactTestRenderer;
    let finishCheck!: (value: typeof baseStatus) => void;
    let finishSave!: (value: { config: { enabled: boolean; channel: string; autoCheck: boolean } }) => void;
    const development = { ...baseStatus, config: { ...baseStatus.config, channel: 'development' }, latestRelease: null, canUpdate: false };
    apiMock.checkUpdateCenter.mockImplementation(() => new Promise((resolve) => { finishCheck = resolve; }));
    apiMock.saveUpdateCenterConfig.mockImplementation(() => new Promise((resolve) => { finishSave = resolve; }));
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { root.root.findAllByType('button').find((button) => collectText(button) === '检查更新')?.props.onClick(); });
      await act(async () => { root.root.findByType(ModernSelect).props.onChange('development'); });
      let saving!: Promise<void>;
      await act(async () => { saving = root.root.findAllByType('button').find((button) => collectText(button) === '保存设置')?.props.onClick(); });
      await act(async () => { finishCheck(baseStatus); });
      expect(root.root.findByType(ModernSelect).props.value).toBe('development');
      apiMock.getUpdateCenterStatus.mockResolvedValue(development);
      await act(async () => { finishSave({ config: development.config }); await saving; });
      expect(collectText(root.root)).toContain('开发通道最新 Release');
      expect(collectText(root.root)).not.toContain('检查中...');
      expect(apiMock.deployUpdateCenter).not.toHaveBeenCalled();
    } finally { root?.unmount(); }
  });

  it('disables update and rollback actions when the runtime is unsupported', async () => {
    apiMock.getUpdateCenterStatus.mockResolvedValue({
      ...baseStatus,
      supported: false,
      reason: 'runtime directory is not marked as a persistent volume',
      canUpdate: false,
      canRollback: false,
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const buttons = root.root.findAllByType('button');
      const updateButton = buttons.find((button) => collectText(button) === '一键升级');
      const rollbackButton = buttons.find((button) => collectText(button) === '回滚');
      expect(updateButton?.props.disabled).toBe(true);
      expect(rollbackButton?.props.disabled).toBe(true);
    } finally {
      root?.unmount();
    }
  });

  it('keeps the task stream abortable when the section unmounts', async () => {
    let streamSignal: AbortSignal | undefined;
    apiMock.streamUpdateCenterTaskLogs.mockImplementation(async (_taskId: string, handlers: { signal?: AbortSignal; onLog?: (entry: { message?: string }) => void }) => {
      streamSignal = handlers.signal;
      handlers.onLog?.({ message: '下载中' });
      await new Promise<void>((resolve) => {
        handlers.signal?.addEventListener('abort', () => resolve(), { once: true });
      });
    });
    let root!: ReactTestRenderer;
    await act(async () => {
      root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
    });
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    const updateButton = root.root.findAllByType('button').find((button) => collectText(button) === '一键升级');
    await act(async () => {
      updateButton?.props.onClick();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(streamSignal).toBeDefined();
    await act(async () => { root.unmount(); });
    expect(streamSignal?.aborted).toBe(true);
  });

  it('coalesces repeated manual checks while the first request is pending', async () => {
    let resolveCheck!: (value: typeof baseStatus) => void;
    apiMock.checkUpdateCenter.mockImplementation(() => new Promise((resolve) => { resolveCheck = resolve; }));
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const checkButton = root.root.findAllByType('button').find((button) => collectText(button) === '检查更新');
      await act(async () => {
        checkButton?.props.onClick();
        checkButton?.props.onClick();
        await Promise.resolve();
      });
      expect(apiMock.checkUpdateCenter).toHaveBeenCalledTimes(1);
      resolveCheck(baseStatus);
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    } finally {
      root?.unmount();
    }
  });

  it('does not let settlement polling supersede a manual check', async () => {
    vi.useFakeTimers();
    let resolveCheck!: (value: typeof baseStatus) => void;
    apiMock.checkUpdateCenter.mockImplementation(() => new Promise((resolve) => { resolveCheck = resolve; }));
    apiMock.streamUpdateCenterTaskLogs.mockRejectedValue(new Error('stream disconnected'));
    apiMock.getTask.mockResolvedValue({ task: { status: 'running', logs: [] } });
    apiMock.getUpdateCenterStatus.mockResolvedValueOnce(baseStatus).mockResolvedValue({ ...baseStatus, updateState: 'restarting', restartPending: true });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const updateButton = root.root.findAllByType('button').find((button) => collectText(button) === '一键升级');
      await act(async () => {
        updateButton?.props.onClick();
        await Promise.resolve();
        await Promise.resolve();
        await Promise.resolve();
      });
      const beforeRealTick = apiMock.getUpdateCenterStatus.mock.calls.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
      expect(apiMock.getUpdateCenterStatus.mock.calls.length).toBeGreaterThan(beforeRealTick);
      const statusCallsBeforeCheck = apiMock.getUpdateCenterStatus.mock.calls.length;
      const checkButton = root.root.findAllByType('button').find((button) => collectText(button) === '检查更新');
      await act(async () => {
        checkButton?.props.onClick();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(apiMock.checkUpdateCenter).toHaveBeenCalledTimes(1);

      await act(async () => {
        vi.advanceTimersByTime(2_000);
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(apiMock.getUpdateCenterStatus.mock.calls.length).toBe(statusCallsBeforeCheck);

      resolveCheck(baseStatus);
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    } finally {
      root?.unmount();
      vi.useRealTimers();
    }
  });

  it('handles a synchronous status adapter failure without an unhandled rejection', async () => {
    apiMock.getUpdateCenterStatus.mockImplementation(() => {
      throw new Error('status adapter unavailable');
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(collectText(root.root)).toContain('更新中心');
    } finally {
      root?.unmount();
    }
  });

  it('handles a synchronous manual-check adapter failure', async () => {
    apiMock.checkUpdateCenter.mockImplementation(() => {
      throw new Error('check adapter unavailable');
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const checkButton = root.root.findAllByType('button').find((button) => collectText(button) === '检查更新');
      await act(async () => {
        checkButton?.props.onClick();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(apiMock.checkUpdateCenter).toHaveBeenCalledTimes(1);
    } finally {
      root?.unmount();
    }
  });

  it('keeps polling after the task stream disconnects once a task id is known', async () => {
    vi.useFakeTimers();
    apiMock.streamUpdateCenterTaskLogs.mockRejectedValue(new Error('stream disconnected'));
    apiMock.getTask.mockResolvedValue({ task: { status: 'running', logs: [] } });
    apiMock.getUpdateCenterStatus.mockResolvedValueOnce(baseStatus).mockResolvedValue({ ...baseStatus, updateState: 'restarting', restartPending: true });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await Promise.resolve(); await Promise.resolve(); });
      const updateButton = root.root.findAllByType('button').find((button) => collectText(button) === '一键升级');
      await act(async () => {
        updateButton?.props.onClick();
        await Promise.resolve();
        await Promise.resolve();
        await Promise.resolve();
      });
      const callsBeforeTick = apiMock.getUpdateCenterStatus.mock.calls.length;
      await act(async () => {
        vi.advanceTimersByTime(2_000);
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(apiMock.getUpdateCenterStatus.mock.calls.length).toBeGreaterThan(callsBeforeTick);
    } finally {
      root?.unmount();
      vi.useRealTimers();
    }
  });

  it.each([
    {
      busy: { updateState: 'restarting', restartPending: true },
      result: 'rolled_back',
      label: '已回滚',
    },
    {
      busy: { updateState: 'downloading', runningTask: { id: 'task-1', status: 'running' } },
      result: 'failed',
      label: '失败',
    },
  ])('watches an existing task after reload and stops after $result', async ({ busy, result, label }) => {
    vi.useFakeTimers();
    const busyStatus = { ...baseStatus, ...busy, canUpdate: false, canRollback: false };
    apiMock.getUpdateCenterStatus
      .mockResolvedValueOnce(busyStatus)
      .mockResolvedValueOnce(busyStatus)
      .mockResolvedValue({ ...baseStatus, updateState: result, lastError: '候选版本未通过健康检查' });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(1);

      await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(2);
      await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(3);
      const text = collectText(root.root);
      expect(text).toContain(`任务日志${label}`);
      expect(text).toContain('候选版本未通过健康检查');
      expect(text).not.toContain('正在等待重启确认');

      await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(3);
    } finally {
      await act(async () => { root?.unmount(); });
      vi.useRealTimers();
    }
  });

  it('stops watching an existing task when the section unmounts', async () => {
    vi.useFakeTimers();
    apiMock.getUpdateCenterStatus.mockResolvedValue({
      ...baseStatus,
      updateState: 'restarting',
      restartPending: true,
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => {
        root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>);
      });
      await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(2);

      await act(async () => { root.unmount(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
      expect(apiMock.getUpdateCenterStatus).toHaveBeenCalledTimes(2);
    } finally {
      await act(async () => { root?.unmount(); });
      vi.useRealTimers();
    }
  });
  it('keeps a channel draft edited while a manual check is in flight', async () => {
    let resolveCheck!: (value: typeof baseStatus) => void;
    apiMock.checkUpdateCenter.mockImplementation(() => new Promise((resolve) => { resolveCheck = resolve; }));
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { root.root.findAllByType('button').find((b) => collectText(b) === '检查更新')!.props.onClick(); });
      await act(async () => { root.root.findByType(ModernSelect).props.onChange('development'); });
      await act(async () => { resolveCheck(baseStatus); });
      expect(root.root.findByType(ModernSelect).props.value).toBe('development');
    } finally { root?.unmount(); }
  });

  it('ignores a pre-task check while keeping current task stream updates', async () => {
    let resolveCheck!: (value: typeof baseStatus) => void;
    let finishStream!: () => void;
    let streamOptions: { onDone: (value: { status: string }) => void };
    apiMock.checkUpdateCenter.mockImplementation(() => new Promise((resolve) => { resolveCheck = resolve; }));
    apiMock.streamUpdateCenterTaskLogs.mockImplementation((_id, options) => {
      streamOptions = options;
      return new Promise<void>((resolve) => { finishStream = resolve; });
    });
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { root.root.findAllByType('button').find((b) => collectText(b) === '检查更新')!.props.onClick(); });
      await act(async () => { root.root.findAllByType('button').find((b) => collectText(b) === '一键升级')!.props.onClick(); });
      await act(async () => { resolveCheck(baseStatus); });
      expect(collectText(root.root)).toContain('任务日志执行中');
      await act(async () => { streamOptions.onDone({ status: 'success' }); finishStream(); });
      expect(collectText(root.root)).toContain('任务日志已完成');
    } finally { root?.unmount(); }
  });

  it('locks checkbox drafts during save and releases a superseded manual check', async () => {
    let resolveOld!: (value: typeof baseStatus) => void;
    let resolveSave!: (value: { config: typeof baseStatus.config }) => void;
    apiMock.checkUpdateCenter.mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; })).mockResolvedValue(baseStatus);
    apiMock.saveUpdateCenterConfig.mockImplementation(() => new Promise((resolve) => { resolveSave = resolve; }));
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { root.root.findAllByType('button').find((b) => collectText(b) === '检查更新')!.props.onClick(); });
      await act(async () => { root.root.findAllByType('button').find((b) => collectText(b) === '保存设置')!.props.onClick(); });
      expect(root.root.findAllByType('input').filter((n) => n.props.type === 'checkbox').every((n) => n.props.disabled)).toBe(true);
      await act(async () => { resolveSave({ config: baseStatus.config }); });
      await act(async () => { await root.root.findAllByType('button').find((b) => collectText(b) === '检查更新')!.props.onClick(); });
      expect(apiMock.checkUpdateCenter).toHaveBeenCalledTimes(2);
      await act(async () => { resolveOld(baseStatus); });
    } finally { root?.unmount(); }
  });

  it('stops bounded restart monitoring with an explicit refresh action', async () => {
    vi.useFakeTimers();
    apiMock.getUpdateCenterStatus.mockResolvedValue({ ...baseStatus, updateState: 'restarting', restartPending: true });
    let root!: ReactTestRenderer;
    try {
      await act(async () => { root = create(<ToastProvider><UpdateCenterSection /></ToastProvider>); });
      await act(async () => { await vi.advanceTimersByTimeAsync(70_000); });
      expect(collectText(root.root)).toContain('重启状态监测已超时');
      const calls = apiMock.getUpdateCenterStatus.mock.calls.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
      expect(apiMock.getUpdateCenterStatus.mock.calls.length).toBe(calls);
      apiMock.getUpdateCenterStatus.mockResolvedValue(baseStatus);
      await act(async () => { await root.root.findAllByType('button').find((b) => collectText(b) === '刷新状态')!.props.onClick(); });
      expect(collectText(root.root)).not.toContain('重启状态监测已超时');
    } finally { root?.unmount(); vi.useRealTimers(); }
  });

});
