import { mapWithConcurrency } from '../shared/async.js';
import type { RuntimeModelProbeResult, RuntimeModelProbeStatus } from './runtimeModelProbe.js';

export type ModelProbeTarget = {
  kind: 'account' | 'token';
  rowId: number;
  modelName: string;
  lastKnownAvailable: boolean | null;
};

type ProbeItemResult = Pick<ModelProbeTarget, 'kind' | 'rowId' | 'modelName'> & {
  status: RuntimeModelProbeStatus | 'timeout' | 'failed' | 'cancelled' | 'not_started' | 'write_unconfirmed';
};

export type ModelAvailabilityProbeAccountResult = {
  accountId: number;
  siteId: number;
  status: 'success' | 'failed' | 'skipped' | 'cancelled';
  scanned: number;
  supported: number;
  unsupported: number;
  inconclusive: number;
  skipped: number;
  updatedRows: number;
  message: string;
  items: ProbeItemResult[];
};

type ProbeOutcome = 'completed' | 'cancelled' | 'infrastructure_error';
type RebuildOutcome = 'unchanged' | 'deferred' | 'needs_verification' | 'completed' | 'failed';

export type ModelAvailabilityProbeExecutionResult = {
  outcome: ProbeOutcome;
  rebuild: RebuildOutcome;
  results: ModelAvailabilityProbeAccountResult[];
  summary: {
    totalAccounts: number;
    success: number;
    failed: number;
    skipped: number;
    cancelled: number;
    scanned: number;
    supported: number;
    unsupported: number;
    inconclusive: number;
    skippedModels: number;
    updatedRows: number;
    rebuiltRoutes: boolean;
  };
};

type ProbeInput = {
  accountId?: number;
  rebuildRoutes?: boolean;
  signal?: AbortSignal;
  concurrency: number;
};

type ProbeOperations<T extends ModelProbeTarget> = {
  listAccountIds(): Promise<number[]>;
  loadAccount(id: number): Promise<{ siteId: number; loadTargets(): Promise<T[]> } | null>;
  claim(id: number): (() => void) | null;
  isCurrent(target: T): Promise<boolean>;
  probe(target: T, signal: AbortSignal): Promise<RuntimeModelProbeResult>;
  write(target: T, available: boolean, latencyMs: number | null): Promise<boolean>;
  rebuildRoutes(signal: AbortSignal): Promise<unknown>;
};

function accountResult(
  accountId: number, siteId: number, items: ProbeItemResult[], skippedMessage?: string,
): ModelAvailabilityProbeAccountResult {
  const counts = {
    supported: 0, unsupported: 0, inconclusive: 0, skipped: 0, timeout: 0,
    failed: 0, write_unconfirmed: 0, cancelled: 0, not_started: 0,
  };
  for (const item of items) counts[item.status]++;
  const { supported, unsupported, skipped } = counts;
  const failed = counts.failed + counts.write_unconfirmed;
  const cancelled = counts.cancelled + counts.not_started;
  const skipReason = skippedMessage ?? (skipped === items.length ? '该连接的模型均已跳过' : undefined);
  const status = skipReason ? 'skipped' : failed ? 'failed' : cancelled ? 'cancelled' : 'success';
  return {
    accountId, siteId, status, items,
    scanned: items.length - counts.not_started,
    supported,
    unsupported,
    inconclusive: counts.inconclusive + counts.timeout,
    skipped,
    updatedRows: supported + unsupported,
    message: skipReason ?? (counts.write_unconfirmed ? '模型探测中断，有写入未确认，请核实结果'
      : failed ? '模型可用性探测完成，存在部分失败'
      : cancelled ? '模型可用性探测已取消' : '模型可用性探测完成'),
  };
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
        results.push(accountResult(accountId, account.siteId, [], '该连接的模型可用性探测正在进行中'));
        continue;
      }
      try {
        const targets = await account.loadTargets();
        const items = await mapWithConcurrency(targets, input.concurrency, runItem);
        results.push(accountResult(accountId, account.siteId, items, targets.length ? undefined : '没有可探测的已发现模型'));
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
  let shutdown = new AbortController();
  const running = new Set<Promise<ModelAvailabilityProbeExecutionResult>>();
  function assertAccepting() {
    shutdown.signal.throwIfAborted();
  }
  return {
    assertAccepting,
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
      const current = shutdown;
      current.abort(Object.assign(new Error('模型探测服务正在关闭'), { statusCode: 503 }));
      await Promise.allSettled(running);
      if (current === shutdown) shutdown = new AbortController();
    },
  };
}
