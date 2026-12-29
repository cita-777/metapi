import { and, asc, eq, exists, isNull, or } from 'drizzle-orm';
import { config } from '../config.js';
import { modelProbeResultSchema, type ModelAvailabilityProbeExecutionResult } from '../contracts/modelAvailabilityProbe.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { appendBackgroundTaskLog, startBackgroundTask } from './backgroundTaskService.js';
import { isUsableAccountToken, ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';
import {
  createModelProbeExecutor,
  type ProbeOperations,
  type ModelProbeTarget,
} from './modelAvailabilityProbeExecutor.js';
import { probeRuntimeModel } from './runtimeModelProbe.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';

export type { ModelAvailabilityProbeAccountResult, ModelAvailabilityProbeExecutionResult } from '../contracts/modelAvailabilityProbe.js';

export class ModelAvailabilityProbeBatchError extends Error {
  readonly result: ModelAvailabilityProbeExecutionResult;
  readonly taskResult: ModelAvailabilityProbeExecutionResult;

  constructor(result: ModelAvailabilityProbeExecutionResult, cancelledByAdmin = false) {
    const reason = result.outcome === 'cancelled' ? (cancelledByAdmin ? '模型探测已取消' : '服务关闭，模型探测已取消')
      : result.outcome === 'completed' && !result.summary.totalAccounts ? '没有可探测的已启用连接'
      : result.outcome === 'completed' ? '模型可用性探测完成' : '模型探测中断';
    const unconfirmed = result.results.some((account) => account.items.some((item) => item.status === 'write_unconfirmed'));
    const followUp = result.rebuild === 'failed' ? '，路由重建失败，请单独重建路由'
      : result.rebuild === 'deferred' ? '，路由尚未重建'
      : unconfirmed ? '，请核实写入结果和路由' : '';
    super(`${reason}，已确认写入 ${result.summary.updatedRows} 项${followUp}`);
    this.name = 'ModelAvailabilityProbeBatchError';
    this.result = result;
    this.taskResult = result;
  }
}

type ProbeAccountContext = {
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
};

type ProbeTarget = ModelProbeTarget & ProbeAccountContext & (
  | { kind: 'account' }
  | { kind: 'token'; tokenId: number; tokenRevision: number; tokenValue: string }
);

let probeSchedulerTimer: ReturnType<typeof setInterval> | null = null;
const probeAccountLeases = new Set<number>();
const probeControllers = new Map<string, AbortController>();

// 切换默认令牌不一定会改变账号身份版本。读取目录、派发请求、写回结果都要核对同一份快照。
function probeRowSnapshot(target: ProbeTarget) {
  const { accounts, sites, accountTokens, modelAvailability, tokenModelAvailability } = schema;
  const owner = exists(db.select({ id: accounts.id }).from(accounts)
    .innerJoin(sites, eq(accounts.siteId, sites.id))
    .where(and(
      eq(accounts.id, target.account.id),
      eq(accounts.identityRevision, target.account.identityRevision),
      exactTextMatch(accounts.accessToken, target.account.accessToken, runtimeDbDialect),
      target.kind === 'account' ? exactTextMatch(accounts.apiToken, target.account.apiToken, runtimeDbDialect) : undefined,
      target.account.status == null ? isNull(accounts.status) : eq(accounts.status, 'active'),
      eq(sites.id, target.site.id),
      eq(sites.status, 'active'),
      eq(sites.platform, target.site.platform),
      exactTextMatch(sites.url, target.site.url, runtimeDbDialect),
      exactTextMatch(sites.apiKey, target.site.apiKey, runtimeDbDialect),
    )));
  const table = target.kind === 'account' ? modelAvailability : tokenModelAvailability;
  const source = target.kind === 'account'
    ? and(
        eq(modelAvailability.accountId, target.account.id),
        or(eq(modelAvailability.isManual, false), isNull(modelAvailability.isManual)),
      )
    : and(
        eq(tokenModelAvailability.tokenId, target.tokenId),
        exists(db.select({ id: accountTokens.id }).from(accountTokens).where(and(
          eq(accountTokens.id, target.tokenId),
          eq(accountTokens.revision, target.tokenRevision),
          exactTextMatch(accountTokens.token, target.tokenValue, runtimeDbDialect),
          eq(accountTokens.accountId, target.account.id),
          eq(accountTokens.accountIdentityRevision, target.account.identityRevision),
          eq(accountTokens.identityStatus, 'active'),
          eq(accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
          eq(accountTokens.enabled, true),
        ))),
      );
  const where = and(
    eq(table.id, target.rowId),
    exactTextMatch(table.modelName, target.modelName, runtimeDbDialect),
    target.lastKnownAvailable === null ? isNull(table.available) : eq(table.available, target.lastKnownAvailable),
    owner,
    source,
  );
  return { table, where };
}

async function isCurrentProbeTarget(target: ProbeTarget): Promise<boolean> {
  const { table, where } = probeRowSnapshot(target);
  return !!(await db.select({ id: table.id }).from(table).where(where).get());
}

async function loadActiveProbeAccountContext(accountId: number): Promise<ProbeAccountContext | null> {
  const accountRow = await db.select()
    .from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId))
    .get();
  if (!accountRow) return null;
  if ((accountRow.accounts.status || 'active') !== 'active') return null;
  if ((accountRow.sites.status || 'active') !== 'active') return null;
  return {
    account: accountRow.accounts,
    site: accountRow.sites,
  };
}

async function loadProbeTargetsForAccount(context: ProbeAccountContext, signal: AbortSignal): Promise<ProbeTarget[]> {
  const targets: ProbeTarget[] = [];
  const accountModels = await db.select()
    .from(schema.modelAvailability)
    .where(eq(schema.modelAvailability.accountId, context.account.id))
    .orderBy(asc(schema.modelAvailability.checkedAt), asc(schema.modelAvailability.id))
    .all();
  for (const row of accountModels) {
    if (row.isManual) continue;
    targets.push({
      kind: 'account',
      rowId: row.id,
      modelName: row.modelName,
      lastKnownAvailable: row.available,
      account: context.account,
      site: context.site,
    });
  }

  if (signal.aborted) return targets;
  const tokenRows = await db.select()
    .from(schema.tokenModelAvailability)
    .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
    .where(and(
      eq(schema.accountTokens.accountId, context.account.id),
      eq(schema.accountTokens.accountIdentityRevision, context.account.identityRevision),
      eq(schema.accountTokens.enabled, true),
      eq(schema.accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
    ))
    .orderBy(asc(schema.tokenModelAvailability.checkedAt), asc(schema.tokenModelAvailability.id))
    .all();
  for (const row of tokenRows) {
    if (!isUsableAccountToken(row.account_tokens)) continue;
    const tokenValue = row.account_tokens.token;
    if (!tokenValue.trim()) continue;
    targets.push({
      kind: 'token',
      rowId: row.token_model_availability.id,
      tokenId: row.account_tokens.id,
      tokenRevision: row.account_tokens.revision,
      modelName: row.token_model_availability.modelName,
      tokenValue,
      lastKnownAvailable: row.token_model_availability.available,
      account: context.account,
      site: context.site,
    });
  }

  return targets;
}

const probeOperations: ProbeOperations<ProbeTarget> = {
  async listAccountIds() {
    return (await db.select({ id: schema.accounts.id })
      .from(schema.accounts)
      .where(eq(schema.accounts.status, 'active'))
      .orderBy(asc(schema.accounts.id))
      .all()).map((row) => row.id);
  },
  async loadAccount(accountId) {
    const context = await loadActiveProbeAccountContext(accountId);
    return context && { siteId: context.site.id, loadTargets: signal => loadProbeTargetsForAccount(context, signal) };
  },
  claim(accountId) {
    if (!Number.isSafeInteger(accountId) || accountId <= 0 || probeAccountLeases.has(accountId)) return null;
    probeAccountLeases.add(accountId);
    return () => { probeAccountLeases.delete(accountId); };
  },
  isCurrent: isCurrentProbeTarget,
  probe: (target, signal) => probeRuntimeModel({
    site: target.site,
    account: target.account,
    modelName: target.modelName,
    timeoutMs: config.modelAvailabilityProbeTimeoutMs,
    tokenValue: target.kind === 'token' ? target.tokenValue : undefined,
    strictBodyCompletion: true,
    beforeRequest: () => isCurrentProbeTarget(target),
    signal,
  }),
  async write(target, available, latencyMs) {
    const { table, where } = probeRowSnapshot(target);
    const patch = { available, latencyMs, checkedAt: new Date().toISOString() };
    const result = await db.update(table).set(patch).where(where).run();
    return result.changes === 1;
  },
  rebuildRoutes: () => routeRefreshWorkflow.rebuildRoutesOnly(),
};
let executor = createModelProbeExecutor(probeOperations);

export async function executeModelAvailabilityProbe(input: {
  accountId?: number;
  rebuildRoutes?: boolean;
  signal?: AbortSignal;
  onProgress?: (accountId: number, completed: number, total: number) => void;
} = {}): Promise<ModelAvailabilityProbeExecutionResult> {
  const batch = await executor.execute({ ...input, concurrency: config.modelAvailabilityProbeConcurrency });
  const result = modelProbeResultSchema.parse(batch);
  if (result.outcome === 'infrastructure_error') throw new ModelAvailabilityProbeBatchError(result);
  return result;
}

export function cancelModelAvailabilityProbeTask(taskId: string): boolean {
  const controller = probeControllers.get(taskId);
  if (!controller) return false;
  controller.abort();
  return true;
}

export function queueModelAvailabilityProbeTask(input: {
  accountId?: number;
  title?: string;
}) {
  executor.assertAccepting();
  const { accountId } = input;
  const title = input.title || (accountId
    ? `探测模型可用性 #${accountId}`
    : '探测全部模型可用性');
  const dedupeKey = `model-availability-probe-${accountId ?? 'all'}`;
  const controller = new AbortController();

  const { task, reused } = startBackgroundTask(
    {
      type: 'model-probe',
      title,
      dedupeKey,
      notifyOnFailure: true,
      successMessage: (currentTask) => {
        const summary = (currentTask.result as ModelAvailabilityProbeExecutionResult | undefined)?.summary;
        if (!summary) return `${title}已完成`;
        return `${title}完成：探测 ${summary.scanned}，可用 ${summary.supported}，不可用 ${summary.unsupported}，不确定 ${summary.inconclusive}`;
      },
      warningMessage: (task) => {
        const { summary } = task.result as ModelAvailabilityProbeExecutionResult;
        if (summary.failed) return `${title}存在部分失败，已写入 ${summary.updatedRows} 项`;
        return '';
      },
      failureMessage: (currentTask) => `${title}失败：${currentTask.error || '未知错误'}`,
    },
    async () => {
      try {
        const result = await executeModelAvailabilityProbe({
          accountId,
          signal: controller.signal,
          onProgress: (id, completed, total) => {
            appendBackgroundTaskLog(task.id, `连接 #${id} 的模型探测进度 ${completed}/${total}`);
          },
        });
        if (result.outcome === 'cancelled' || result.rebuild === 'failed' || (accountId && !result.summary.totalAccounts)) {
          throw new ModelAvailabilityProbeBatchError(result, controller.signal.aborted);
        }
        return result;
      } catch (error) {
        if (error instanceof ModelAvailabilityProbeBatchError) throw error;
        throw new Error('模型探测结果未确认，请核实已保存的结果');
      } finally {
        probeControllers.delete(task.id);
      }
    },
  );
  // 复用时保留原执行器的控制器。请求断开或退订不影响任务本身。
  if (!reused) probeControllers.set(task.id, controller);
  return { taskId: task.id, reused };
}

export function startModelAvailabilityProbeScheduler(intervalMs = config.modelAvailabilityProbeIntervalMs) {
  stopModelAvailabilityProbeScheduler();
  if (!config.modelAvailabilityProbeEnabled || executor.stopped) {
    return {
      enabled: false,
      intervalMs: 0,
    };
  }

  const safeIntervalMs = Math.max(60_000, Math.trunc(intervalMs));
  probeSchedulerTimer = setInterval(() => {
    void queueModelAvailabilityProbeTask({
      title: '后台模型可用性探测',
    });
  }, safeIntervalMs);
  probeSchedulerTimer.unref();
  return {
    enabled: true,
    intervalMs: safeIntervalMs,
  };
}

export function stopModelAvailabilityProbeScheduler() {
  if (probeSchedulerTimer) {
    clearInterval(probeSchedulerTimer);
    probeSchedulerTimer = null;
  }
}

export function shutdownModelAvailabilityProbeService(): Promise<void> {
  stopModelAvailabilityProbeScheduler();
  return executor.stop();
}

export function __resetModelAvailabilityProbeExecutionStateForTests(): void {
  probeAccountLeases.clear();
  probeControllers.clear();
  executor = createModelProbeExecutor(probeOperations);
}
