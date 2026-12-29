import { describe, expect, it, vi } from 'vitest';
import { createModelProbeExecutor } from './modelAvailabilityProbeExecutor.js';
import type { RuntimeModelProbeResult } from './runtimeModelProbe.js';

const supported: RuntimeModelProbeResult = { status: 'supported', latencyMs: 12, reason: 'OK' };

function harness() {
  const targets = [1, 2, 3, 4].map((rowId) => ({
    kind: 'account' as const, rowId, modelName: `model-${rowId}`, lastKnownAvailable: false,
    tokenValue: 'private-token',
  }));
  type Target = typeof targets[number];
  const listAccountIds = vi.fn(async () => [1]);
  const loadTargets = vi.fn(async () => targets);
  const loadAccount = vi.fn(async (id: number) => id === 2 ? null : { siteId: 10, loadTargets });
  const release = vi.fn();
  const claim = vi.fn((id: number) => id === 3 ? null : release);
  const isCurrent = vi.fn(async () => true);
  const probe = vi.fn(async (_target: Target, _signal: AbortSignal) => supported);
  const write = vi.fn(async (_target: Target, _available: boolean) => true);
  const rebuildRoutes = vi.fn(async (_signal: AbortSignal) => {});
  const executor = createModelProbeExecutor({ listAccountIds, loadAccount, claim, isCurrent, probe, write, rebuildRoutes });
  const controller = new AbortController();
  const run = (concurrency = 2, onProgress?: () => void) => executor.execute({ concurrency, signal: controller.signal, onProgress });
  return { run, stop: executor.stop, controller, targets, listAccountIds, loadAccount, loadTargets, claim, release, isCurrent, probe, write, rebuildRoutes };
}

describe('模型可用性批次执行器', () => {
  it('按账号分组，隔离单项异常，并发 2 时乱序完成的 4 项按原序返回并写入 3 项', async () => {
    const h = harness();
    h.listAccountIds.mockResolvedValue([2, 3, 1]);
    let active = 0;
    let peak = 0;
    const first = Promise.withResolvers<void>();
    const last = Promise.withResolvers<void>();
    h.probe.mockImplementation(async ({ rowId }) => {
      peak = Math.max(peak, ++active);
      try {
        if (rowId === 1) await first.promise;
        if (rowId === 2) throw new Error('private-token');
        if (rowId === 4) last.resolve();
        return supported;
      } finally {
        active--;
      }
    });
    const pending = h.run();
    await last.promise;
    first.resolve();
    const result = await pending;
    expect(peak).toBe(2);
    expect(active).toBe(0);
    expect(h.probe).toHaveBeenCalledTimes(4);
    expect(h.write.mock.calls.map(([item]) => item.rowId).sort()).toEqual([1, 3, 4]);
    expect(h.claim.mock.calls).toEqual([[3], [1]]);
    expect(h.release).toHaveBeenCalledTimes(1);
    expect(result).toMatchObject({
      outcome: 'completed', rebuild: 'completed',
      summary: { totalAccounts: 2, skipped: 1, failed: 1, scanned: 4, updatedRows: 3, supported: 3 },
      results: [
        { accountId: 3, status: 'skipped', items: [] },
        { accountId: 1, status: 'failed', items: [
          { rowId: 1, status: 'supported' }, { rowId: 2, status: 'failed' },
          { rowId: 3, status: 'supported' }, { rowId: 4, status: 'supported' },
        ] },
      ],
    });
    expect(JSON.stringify(result)).not.toContain('private-token');
    expect(h.rebuildRoutes).toHaveBeenCalledTimes(1);
  });

  it('分别报告单项失败、无法判断、超时和跳过，不写入也不重建', async () => {
    const h = harness();
    const unknown = { ...supported, status: 'inconclusive' as const };
    h.probe.mockResolvedValueOnce({ ...unknown, failure: 'upstream' })
      .mockResolvedValueOnce(unknown)
      .mockResolvedValueOnce({ ...unknown, failure: 'timeout' })
      .mockResolvedValueOnce({ ...supported, status: 'skipped' });
    const result = await h.run();
    expect(result.results[0].items.map((item) => item.status)).toEqual(['failed', 'inconclusive', 'timeout', 'skipped']);
    expect(result.summary).toMatchObject({ failed: 1, inconclusive: 2, skippedModels: 1, updatedRows: 0 });
    expect(h.write).not.toHaveBeenCalled();
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it('写入异常后停止派发，保留已提交项，等待并行写入结束后释放', async () => {
    const h = harness();
    h.listAccountIds.mockResolvedValue([1, 4]);
    const stopped = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const writing = Promise.withResolvers<void>();
    const committed: number[] = [];
    h.probe.mockImplementation(async ({ rowId }, signal) => {
      if (rowId === 2) signal.addEventListener('abort', () => stopped.resolve(), { once: true });
      return supported;
    });
    h.write.mockImplementation(async ({ rowId }) => {
      if (rowId === 2) {
        writing.resolve();
        await finish.promise;
      }
      if (rowId === 3) {
        await writing.promise;
        throw new Error('database: private-token');
      }
      committed.push(rowId);
      return true;
    });
    const pending = h.run();
    await stopped.promise;
    expect(committed).toEqual([1]);
    expect(h.release).not.toHaveBeenCalled();
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
    finish.resolve();
    const result = await pending;
    expect(result.outcome).toBe('infrastructure_error');
    expect(result.results[0].items.map((item) => item.status)).toEqual([
      'supported', 'supported', 'write_unconfirmed', 'not_started',
    ]);
    expect(result.summary.updatedRows).toBe(2);
    expect(committed).toEqual([1, 2]);
    expect(h.rebuildRoutes).toHaveBeenCalledTimes(1);
    expect(h.loadAccount.mock.calls).toEqual([[1]]);
    expect(h.probe).toHaveBeenCalledTimes(3);
    expect(h.release).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(result)).not.toContain('private-token');
  });

  it.each(['completed', 'failed'])('首项变更已提交、次项写入异常时只重建一次，重建结果 %s 不覆盖批次故障', async (rebuild) => {
    const h = harness();
    h.write.mockResolvedValueOnce(true).mockRejectedValueOnce(new Error('database'));
    if (rebuild === 'failed') h.rebuildRoutes.mockRejectedValueOnce(new Error('private-token'));
    const result = await h.run(1);
    expect(result).toMatchObject({
      outcome: 'infrastructure_error', rebuild,
      summary: { updatedRows: 1, failed: 1, rebuiltRoutes: rebuild === 'completed' },
      results: [{ items: [
        { status: 'supported' }, { status: 'write_unconfirmed' }, { status: 'not_started' }, { status: 'not_started' },
      ] }],
    });
    expect(h.probe).toHaveBeenCalledTimes(2);
    expect(h.write).toHaveBeenCalledTimes(2);
    expect(h.probe.mock.calls[0][1].aborted).toBe(true);
    expect(h.rebuildRoutes).toHaveBeenCalledTimes(1);
    expect(h.rebuildRoutes.mock.calls[0][0].aborted).toBe(false);
    expect(h.release).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(result)).not.toContain('private-token');
  });

  it.each(['cancel', 'shutdown'])('已有变更，后续写入期间发生 %s 和数据库异常时不启动重建', async (stop) => {
    const h = harness();
    const writing = Promise.withResolvers<void>();
    const write = Promise.withResolvers<boolean>();
    h.write.mockResolvedValueOnce(true).mockImplementationOnce(() => {
      writing.resolve();
      return write.promise;
    });
    const pending = h.run(1);
    await writing.promise;
    const stopping = stop === 'shutdown' ? h.stop() : h.controller.abort();
    write.reject(new Error('database'));
    await stopping;
    expect(await pending).toMatchObject({
      outcome: 'infrastructure_error', rebuild: 'needs_verification', summary: { updatedRows: 1 },
    });
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it('读取下一组目标失败时释放账号，保留前组结果并停止加载后续账号', async () => {
    const h = harness();
    h.listAccountIds.mockResolvedValue([1, 4, 5]);
    h.loadTargets.mockResolvedValueOnce(h.targets).mockRejectedValueOnce(new Error('database'));
    const result = await h.run();
    expect(result).toMatchObject({ outcome: 'infrastructure_error', summary: { updatedRows: 4 } });
    expect(h.claim.mock.calls).toEqual([[1], [4]]);
    expect(h.release).toHaveBeenCalledTimes(2);
  });

  it('可用性已提交但连接断开时提示核实路由，不重放探测或写入', async () => {
    const h = harness();
    let persisted = false;
    h.write.mockImplementationOnce(async (_, available) => {
      persisted = available;
      throw new Error('lost connection after commit');
    });
    expect(await h.run(1)).toMatchObject({
      outcome: 'infrastructure_error', rebuild: 'needs_verification',
      summary: { updatedRows: 0, rebuiltRoutes: false },
      results: [{ items: [
        { status: 'write_unconfirmed' }, { status: 'not_started' }, { status: 'not_started' }, { status: 'not_started' },
      ] }],
    });
    expect(persisted).toBe(true);
    expect(h.write).toHaveBeenCalledTimes(1);
    expect(h.probe).toHaveBeenCalledTimes(1);
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it.each(['cancelled', 'infrastructure_error'] as const)('派发前复核数据库时发生 %s 就停止探测并释放账号', async (outcome) => {
    const h = harness();
    h.isCurrent.mockImplementationOnce(async () => {
      if (outcome === 'infrastructure_error') throw new Error('database');
      h.controller.abort();
      return true;
    });
    expect(await h.run(1)).toMatchObject({ outcome, summary: { updatedRows: 0 } });
    expect(h.isCurrent).toHaveBeenCalledTimes(1);
    expect(h.probe).not.toHaveBeenCalled();
    expect(h.write).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it('目录返回后的资格复核失败时中断批次，保留已确认的写入', async () => {
    const h = harness();
    h.probe.mockResolvedValueOnce(supported).mockResolvedValueOnce({
      status: 'inconclusive', failure: 'infrastructure', latencyMs: null, reason: '无法核实模型探测条件',
    });
    const result = await h.run(1);
    expect(result).toMatchObject({
      outcome: 'infrastructure_error', rebuild: 'completed',
      summary: { updatedRows: 1, failed: 1 },
      results: [{ status: 'failed', items: [
        { status: 'supported' }, { status: 'failed' }, { status: 'not_started' }, { status: 'not_started' },
      ] }],
    });
    expect(h.probe).toHaveBeenCalledTimes(2);
    expect(h.write).toHaveBeenCalledTimes(1);
    expect(h.rebuildRoutes).toHaveBeenCalledTimes(1);
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it('启动前取消不读库、不占用账号', async () => {
    const h = harness();
    h.controller.abort();
    expect(await h.run()).toMatchObject({ outcome: 'cancelled', results: [] });
    expect(h.listAccountIds).not.toHaveBeenCalled();
    expect(h.claim).not.toHaveBeenCalled();
    expect(h.release).not.toHaveBeenCalled();
  });

  it('账号资格读取期间取消，即使随后确认账号可用也不取得占用', async () => {
    const h = harness();
    h.loadAccount.mockImplementationOnce(async () => {
      h.controller.abort();
      return { siteId: 10, loadTargets: h.loadTargets };
    });
    expect(await h.run()).toMatchObject({ outcome: 'cancelled', results: [] });
    expect(h.claim).not.toHaveBeenCalled();
    expect(h.loadTargets).not.toHaveBeenCalled();
  });

  it.each([
    ['cancel', 0], ['cancel', 2], ['shutdown', 0], ['shutdown', 2],
  ] as const)('读取目标期间 %s，已读 %i 项只记为未开始，等读取结束再释放账号', async (stop, count) => {
    const h = harness();
    h.listAccountIds.mockResolvedValue([1, 4]);
    const loading = Promise.withResolvers<void>();
    const loaded = Promise.withResolvers<typeof h.targets>();
    h.loadTargets.mockImplementationOnce(() => {
      loading.resolve();
      return loaded.promise;
    });
    const progress = vi.fn();
    const pending = h.run(2, progress);
    await loading.promise;
    const stopping = stop === 'shutdown' ? h.stop() : h.controller.abort();
    expect(h.release).not.toHaveBeenCalled();
    const known = h.targets.slice(0, count);
    loaded.resolve(known);
    await stopping;
    const result = await pending;
    expect(result).toMatchObject({
      outcome: 'cancelled', rebuild: 'unchanged',
      summary: { totalAccounts: 1, cancelled: 1, skipped: 0, scanned: 0, skippedModels: 0, updatedRows: 0 },
      results: [{
        accountId: 1, status: 'cancelled', scanned: 0, skipped: 0,
        message: expect.stringMatching(/已取消.*目标列表.*完整/),
      }],
    });
    expect(result.results[0].items).toEqual(known.map(({ kind, rowId, modelName }) => ({
      kind, rowId, modelName, status: 'not_started',
    })));
    expect(h.loadAccount.mock.calls).toEqual([[1]]);
    expect(h.loadTargets).toHaveBeenCalledTimes(1);
    expect(h.release).toHaveBeenCalledTimes(1);
    expect(h.isCurrent).not.toHaveBeenCalled();
    expect(h.probe).not.toHaveBeenCalled();
    expect(h.write).not.toHaveBeenCalled();
    expect(progress).not.toHaveBeenCalled();
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
  });

  it.each([
    [0, '没有可探测的已发现模型'], [1, '该连接的模型均已跳过'],
  ] as const)('完整读取 %i 项后仍区分没有目标和全部跳过', async (count, message) => {
    const h = harness();
    h.loadTargets.mockResolvedValueOnce(h.targets.slice(0, count));
    h.isCurrent.mockResolvedValue(false);
    expect(await h.run()).toMatchObject({
      outcome: 'completed', rebuild: 'unchanged',
      summary: { totalAccounts: 1, cancelled: 0, skipped: 1, scanned: count, skippedModels: count, updatedRows: 0 },
      results: [{ status: 'skipped', message, items: count ? [{ status: 'skipped' }] : [] }],
    });
    expect(h.release).toHaveBeenCalledTimes(1);
  });

  it.each(['read', 'delayed', 'shutdown'] as const)('取消阶段 %s 等到读取真正结束，迟到结果不写回', async (phase) => {
    const h = harness();
    const entered = Promise.withResolvers<AbortSignal>();
    const finish = Promise.withResolvers<void>();
    let active = 0;
    h.probe.mockImplementation(async (_, signal) => {
      active++;
      entered.resolve(signal);
      try {
        if (phase === 'read') {
          await new Promise<void>((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
        } else {
          await finish.promise;
        }
        return supported;
      } finally {
        active--;
      }
    });
    const activeAtRelease: number[] = [];
    h.release.mockImplementation(() => activeAtRelease.push(active));
    const pending = h.run(1);
    const signal = await entered.promise;
    const stopping = phase === 'shutdown' ? h.stop() : h.controller.abort();
    expect(signal.aborted).toBe(true);
    if (phase !== 'read') {
      expect(active).toBe(1);
      expect(h.release).not.toHaveBeenCalled();
      if (phase === 'shutdown') await expect(h.run()).rejects.toMatchObject({ statusCode: 503 });
      finish.resolve();
    }
    await stopping;
    if (phase === 'shutdown') expect(active).toBe(0);
    const result = await pending;
    expect(result.outcome).toBe('cancelled');
    expect(result.results[0].message).toBe('模型可用性探测已取消');
    expect(result.results[0].items.map((item) => item.status)).toEqual(['cancelled', 'not_started', 'not_started', 'not_started']);
    expect(h.claim).toHaveBeenCalledTimes(1);
    expect(h.release).toHaveBeenCalledTimes(1);
    expect(activeAtRelease).toEqual([0]);
    expect(h.probe).toHaveBeenCalledTimes(1);
    expect(h.write).not.toHaveBeenCalled();
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
    expect(active).toBe(0);
  });

  it('写入中取消不打断提交，先记录写入结果再释放，不开始下一项', async () => {
    const h = harness();
    const writing = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const events: string[] = [];
    h.write.mockImplementation(async () => {
      writing.resolve();
      await finish.promise;
      events.push('committed');
      return true;
    });
    h.release.mockImplementation(() => events.push('released'));
    const pending = h.run(1);
    await writing.promise;
    h.controller.abort();
    expect(h.release).not.toHaveBeenCalled();
    finish.resolve();
    const result = await pending;
    expect(events).toEqual(['committed', 'released']);
    expect(result).toMatchObject({ outcome: 'cancelled', rebuild: 'deferred', summary: { scanned: 1, updatedRows: 1 } });
    expect(result.results[0].items[0].status).toBe('supported');
    expect(h.probe).toHaveBeenCalledTimes(1);
    expect(h.write).toHaveBeenCalledTimes(1);
    expect(h.rebuildRoutes).not.toHaveBeenCalled();
  });

  it('多组变更合并重建，失败单独报告，不重发探测或写入', async () => {
    const h = harness();
    h.listAccountIds.mockResolvedValue([1, 4]);
    h.rebuildRoutes.mockRejectedValue(new Error('private-token'));
    const result = await h.run();
    expect(result).toMatchObject({
      outcome: 'completed', rebuild: 'failed',
      summary: { success: 2, failed: 0, updatedRows: 8, rebuiltRoutes: false },
    });
    expect(h.rebuildRoutes).toHaveBeenCalledTimes(1);
    expect(h.probe).toHaveBeenCalledTimes(8);
    expect(h.write).toHaveBeenCalledTimes(8);
    expect(h.release).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(result)).not.toContain('private-token');
  });
});
