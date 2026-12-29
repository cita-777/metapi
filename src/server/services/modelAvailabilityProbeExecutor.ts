import { mapWithConcurrency } from '../shared/async.js';
import type { RuntimeModelProbeResult } from './runtimeModelProbe.js';
import type { ModelAvailabilityProbeAccountResult, ModelAvailabilityProbeExecutionResult } from '../contracts/modelAvailabilityProbe.js';

export type ModelProbeTarget = {
  kind: 'account' | 'token';
  rowId: number;
  modelName: string;
  lastKnownAvailable: boolean | null;
};

type ProbeItemResult = ModelAvailabilityProbeAccountResult['items'][number];
type ProbeOutcome = ModelAvailabilityProbeExecutionResult['outcome'];
type RebuildOutcome = ModelAvailabilityProbeExecutionResult['rebuild'];

type ProbeInput = {
  accountId?: number;
  rebuildRoutes?: boolean;
  signal?: AbortSignal;
  concurrency: number;
  onProgress?: (accountId: number, completed: number, total: number) => void;
};

export type ProbeOperations<T extends ModelProbeTarget> = {
  listAccountIds(): Promise<number[]>;
  loadAccount(id: number): Promise<{ siteId: number; loadTargets(signal: AbortSignal): Promise<T[]> } | null>;
  claim(id: number): (() => void) | null;
  isCurrent(target: T): Promise<boolean>;
  probe(target: T, signal: AbortSignal): Promise<RuntimeModelProbeResult>;
  write(target: T, available: boolean, latencyMs: number | null): Promise<boolean>;
  rebuildRoutes(signal: AbortSignal): Promise<unknown>;
};

function accountResult(
  accountId: number, siteId: number, items: ProbeItemResult[], targetLoad: 'busy' | 'cancelled' | 'completed',
): ModelAvailabilityProbeAccountResult {
  const counts = {
    supported: 0, unsupported: 0, inconclusive: 0, skipped: 0, timeout: 0,
    failed: 0, write_unconfirmed: 0, cancelled: 0, not_started: 0,
  };
  for (const item of items) counts[item.status]++;
  const { supported, unsupported, skipped } = counts;
  const result = {
    accountId, siteId, items,
    scanned: items.length - counts.not_started,
    supported,
    unsupported,
    inconclusive: counts.inconclusive + counts.timeout,
    skipped,
    updatedRows: supported + unsupported,
  };
  if (targetLoad === 'busy') return { ...result, status: 'skipped', message: '该连接的模型可用性探测正在进行中' };
  if (targetLoad === 'cancelled') {
    return { ...result, status: 'cancelled', message: '模型可用性探测已取消，无法确认目标列表是否完整' };
  }
  if (skipped === items.length) {
    return { ...result, status: 'skipped', message: items.length ? '该连接的模型均已跳过' : '没有可探测的已发现模型' };
  }
  if (counts.write_unconfirmed) return { ...result, status: 'failed', message: '模型探测中断，有写入未确认，请核实结果' };
  if (counts.failed) return { ...result, status: 'failed', message: '模型可用性探测完成，存在部分失败' };
  if (counts.cancelled || counts.not_started) return { ...result, status: 'cancelled', message: '模型可用性探测已取消' };
  return { ...result, status: 'success', message: '模型可用性探测完成' };
}

function summarizeProbeResults(
  results: ModelAvailabilityProbeAccountResult[], outcome: ProbeOutcome, rebuild: RebuildOutcome,
): ModelAvailabilityProbeExecutionResult {
  return {
    results, outcome, rebuild,
    summary: {
      totalAccounts: results.length,
      success: results.filter((item) => item.status === 'success').length,
      failed: results.filter((item) => item.status === 'failed').length,
      skipped: results.filter((item) => item.status === 'skipped').length,
      cancelled: results.filter((item) => item.status === 'cancelled').length,
      scanned: results.reduce((sum, item) => sum + item.scanned, 0),
      supported: results.reduce((sum, item) => sum + item.supported, 0),
      unsupported: results.reduce((sum, item) => sum + item.unsupported, 0),
      inconclusive: results.reduce((sum, item) => sum + item.inconclusive, 0),
      skippedModels: results.reduce((sum, item) => sum + item.skipped, 0),
      updatedRows: results.reduce((sum, item) => sum + item.updatedRows, 0),
      rebuiltRoutes: rebuild === 'completed',
    },
  };
}

async function runProbeBatch<T extends ModelProbeTarget>(
  ops: ProbeOperations<T>, input: ProbeInput, shutdown: AbortSignal,
): Promise<ModelAvailabilityProbeExecutionResult> {
  const failure = new AbortController();
  const cancellation = input.signal ? AbortSignal.any([shutdown, input.signal]) : shutdown;
  const signal = AbortSignal.any([failure.signal, cancellation]);
  const results: ModelAvailabilityProbeAccountResult[] = [];
  let changed = false;
  let needsVerification = false;

  async function runItem(target: T): Promise<ProbeItemResult> {
    // 目标里有账号和令牌，回执只取定位模型所需的字段。
    const { kind, rowId, modelName } = target;
    const item = { kind, rowId, modelName };
    if (signal.aborted) return { ...item, status: 'not_started' };
    try {
      const current = await ops.isCurrent(target);
      if (signal.aborted) return { ...item, status: 'not_started' };
      if (!current) return { ...item, status: 'skipped' };
    } catch {
      failure.abort();
      return { ...item, status: 'failed' };
    }
    let read: RuntimeModelProbeResult;
    try {
      read = await ops.probe(target, signal);
    } catch {
      return { ...item, status: signal.aborted ? 'cancelled' : 'failed' };
    }
    if (read.failure === 'infrastructure') {
      failure.abort();
      return { ...item, status: 'failed' };
    }
    // 底层请求可能在超时后才退出，此时批次也可能已取消。
    if (read.failure === 'timeout') return { ...item, status: 'timeout' };
    if (signal.aborted || read.failure === 'cancelled') return { ...item, status: 'cancelled' };
    if (read.failure === 'upstream') return { ...item, status: 'failed' };
    if (read.status === 'inconclusive' || read.status === 'skipped') return { ...item, status: read.status };

    const available = read.status === 'supported';
    const changesAvailability = available !== target.lastKnownAvailable;
    try {
      // 写入一旦开始就等到结束。不能让某一项的拒绝使并发助手提前返回、释放账号。
      const written = await ops.write(target, available, read.latencyMs);
      if (!written) return { ...item, status: 'skipped' };
      if (changesAvailability) changed = true;
      return { ...item, status: read.status };
    } catch {
      if (changesAvailability) needsVerification = true;
      failure.abort();
      return { ...item, status: 'write_unconfirmed' };
    }
  }

  try {
    const accountIds = signal.aborted ? [] : input.accountId ? [input.accountId] : await ops.listAccountIds();
    for (const accountId of accountIds) {
      if (signal.aborted) break;
      const account = await ops.loadAccount(accountId);
      if (signal.aborted) break;
      if (!account) continue;
      const release = ops.claim(accountId);
      if (!release) {
        results.push(accountResult(accountId, account.siteId, [], 'busy'));
        continue;
      }
      try {
        const targets = await account.loadTargets(signal);
        // 取消可能让加载器在查询令牌模型前返回。此处记录状态，避免把后续探测中的取消误算为读取中断。
        const targetLoad = cancellation.aborted ? 'cancelled' : 'completed';
        let completed = 0;
        const items = await mapWithConcurrency(targets, input.concurrency, async target => {
          const item = await runItem(target);
          if (item.status !== 'not_started') {
            // 进度发布失败不能让并发助手提前返回，仍须等待其他读取和写入。
            try { input.onProgress?.(accountId, ++completed, targets.length); } catch { /* 只影响观察者 */ }
          }
          return item;
        });
        results.push(accountResult(accountId, account.siteId, items, targetLoad));
      } finally {
        release();
      }
    }
  } catch {
    failure.abort();
  }

  let rebuild: RebuildOutcome = needsVerification ? 'needs_verification' : changed ? 'deferred' : 'unchanged';
  // 内部故障只停止派发。已开始的写入全部结算后，仍要为确认的变更重建一次路由。
  if (changed && input.rebuildRoutes !== false && !cancellation.aborted) {
    try {
      await ops.rebuildRoutes(cancellation);
      rebuild = 'completed';
    } catch {
      rebuild = 'failed';
    }
  }
  const outcome = failure.signal.aborted ? 'infrastructure_error' : cancellation.aborted ? 'cancelled' : 'completed';
  return summarizeProbeResults(results, outcome, rebuild);
}

export function createModelProbeExecutor<T extends ModelProbeTarget>(ops: ProbeOperations<T>) {
  const shutdown = new AbortController();
  const running = new Set<Promise<ModelAvailabilityProbeExecutionResult>>();
  function assertAccepting() {
    shutdown.signal.throwIfAborted();
  }
  return {
    assertAccepting,
    get stopped() { return shutdown.signal.aborted; },
    async execute(input: ProbeInput) {
      assertAccepting();
      const batch = runProbeBatch(ops, input, shutdown.signal);
      running.add(batch);
      try {
        return await batch;
      } finally {
        running.delete(batch);
      }
    },
    async stop() {
      shutdown.abort(Object.assign(new Error('模型探测服务正在关闭'), { statusCode: 503 }));
      await Promise.allSettled(running);
    },
  };
}
