// @vitest-environment jsdom
import { act, renderHook } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { api, ApiError } from '../../../../api';
import { server, setupPageTests } from '@/testing/page';
import { getAuthSession, persistAuthSession } from '../../../../authSession';
import { deferred } from '../../../../test-utils/deferred';
import { taskSnapshot } from '../../../../test-utils/taskEvents';
import { useOperationsAction } from './useOperations';

const invalidated = vi.hoisted(() => vi.fn());
vi.mock('@/app/domainResources', () => ({ invalidateDomains: invalidated, useDomainResource: vi.fn() }));

setupPageTests();
beforeEach(() => { invalidated.mockClear(); });

it('保留已校验的部分导入结果，刷新涉及的资源，不弹出成功提示', async () => {
  const { result } = renderHook(() => useOperationsAction());
  const partial = {
    outcome: 'partial', committedSections: ['accounts'], message: '设置段未导入',
    allImported: false, sectionResults: { accounts: 'committed', preferences: 'failed' },
    application: { state: 'applied', appliedFields: [], pendingFields: [], restartRequired: false },
    warningCount: 0,
  };
  server.on({ 'POST /api/trpc/backup.import': partial });
  await act(async () => {
    const receipt = await result.current.run(options => api.backup.import({}, options), ['accounts', 'settings'], '');
    expect(receipt).toEqual(partial);
  });
  expect(result.current.notice).toBe('');
  expect(invalidated).toHaveBeenCalledWith(['accounts', 'settings'], expect.any(Object));
});

it('错误正文不返回给成功分支，仍刷新可能已提交的资源', async () => {
  const { result } = renderHook(() => useOperationsAction());
  await act(async () => {
    const receipt = await result.current.run(async () => {
      throw new ApiError(500, '提交结果未确认', { success: true, outcome: 'complete' });
    }, ['accounts', 'settings']);
    expect(receipt).toBeUndefined();
  });
  expect(result.current.error).toBe('提交结果未确认');
  expect(result.current.notice).toBe('');
  expect(invalidated).toHaveBeenCalledWith(['accounts', 'settings'], expect.any(Object));
});

it('等待公告任务结束，任务成功也要说明失败项数', async () => {
  vi.spyOn(api, 'watchTask').mockResolvedValue(taskSnapshot('sync-task', { result: { failed: 2 } }));
  const { result } = renderHook(() => useOperationsAction());
  await act(async () => {
    await result.current.run(async () => ({ taskId: 'sync-task' }), ['announcements'], '同步完成');
  });
  expect(invalidated).toHaveBeenCalledOnce();
  expect(api.watchTask).toHaveBeenCalledWith('sync-task', expect.objectContaining({ signal: expect.any(AbortSignal) }));
  expect(result.current.error).toContain('2');
  expect(result.current.notice).not.toBe('同步完成');
});

it('HTTP 成功时仍保留业务失败原因', async () => {
  const { result } = renderHook(() => useOperationsAction());
  await act(async () => {
    await result.current.run(async () => ({ success: false, message: '签到失败' }), ['checkin']);
  });
  expect(result.current.error).toBe('签到失败');
  expect(result.current.notice).toBe('');
});

it('替换管理身份后忽略旧请求的回执', async () => {
  const pending = deferred<unknown>();
  const { result } = renderHook(() => useOperationsAction());
  let running!: Promise<unknown>;
  act(() => { running = result.current.run(() => pending.promise, ['settings']); });
  const original = getAuthSession();
  persistAuthSession(undefined, 'admin-b');
  expect(original.signal.aborted).toBe(true);
  await act(async () => {
    pending.resolve({ success: true, message: '旧会话的结果' });
    await running;
  });
  expect(result.current.notice).toBe('');
  expect(invalidated).not.toHaveBeenCalled();
});

it('离页时中止正在读取的操作', async () => {
  const pending = deferred<unknown>();
  const { result, unmount } = renderHook(() => useOperationsAction());
  let signal: AbortSignal | null | undefined;
  let running!: Promise<unknown>;
  act(() => {
    running = result.current.run(options => {
      signal = options.signal;
      return pending.promise;
    });
  });
  unmount();
  expect(signal?.aborted).toBe(true);
  pending.resolve({ success: true });
  await running;
  expect(invalidated).not.toHaveBeenCalled();
});
