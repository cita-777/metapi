import { and, asc, eq, exists, isNull, or } from 'drizzle-orm';
import { config } from '../config.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { startBackgroundTask } from './backgroundTaskService.js';
import { isUsableAccountToken, ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';
import {
  createModelProbeExecutor,
  type ModelAvailabilityProbeExecutionResult,
  type ModelProbeTarget,
} from './modelAvailabilityProbeExecutor.js';
import { probeRuntimeModel } from './runtimeModelProbe.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';

export type { ModelAvailabilityProbeAccountResult, ModelAvailabilityProbeExecutionResult } from './modelAvailabilityProbeExecutor.js';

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

async function updateProbeRow(target: ProbeTarget, available: boolean, latencyMs: number | null): Promise<boolean> {
  const patch = { available, latencyMs, checkedAt: new Date().toISOString() };
  const { accounts, sites, accountTokens, modelAvailability, tokenModelAvailability } = schema;
  // 网络返回时连接可能已换绑或停用。把复核放进同一条更新，未命中不计入提交数。
  const owner = exists(db.select({ id: accounts.id }).from(accounts)
    .innerJoin(sites, eq(accounts.siteId, sites.id))
    .where(and(
      eq(accounts.id, target.account.id),
      eq(accounts.identityRevision, target.account.identityRevision),
      target.account.status == null ? isNull(accounts.status) : eq(accounts.status, 'active'),
      eq(sites.id, target.site.id),
      eq(sites.status, 'active'),
      eq(sites.platform, target.site.platform),
      exactTextMatch(sites.url, target.site.url, runtimeDbDialect),
    )));
  if (target.kind === 'account') {
    const result = await db.update(modelAvailability).set(patch).where(and(
      eq(modelAvailability.id, target.rowId),
      eq(modelAvailability.accountId, target.account.id),
      exactTextMatch(modelAvailability.modelName, target.modelName, runtimeDbDialect),
      or(eq(modelAvailability.isManual, false), isNull(modelAvailability.isManual)),
      owner,
    )).run();
    return result.changes === 1;
  }

  const result = await db.update(tokenModelAvailability).set(patch).where(and(
    eq(tokenModelAvailability.id, target.rowId),
    eq(tokenModelAvailability.tokenId, target.tokenId),
    exactTextMatch(tokenModelAvailability.modelName, target.modelName, runtimeDbDialect),
    owner,
    exists(db.select({ id: accountTokens.id }).from(accountTokens).where(and(
      eq(accountTokens.id, target.tokenId),
      eq(accountTokens.revision, target.tokenRevision),
      eq(accountTokens.accountId, target.account.id),
      eq(accountTokens.accountIdentityRevision, target.account.identityRevision),
      eq(accountTokens.identityStatus, 'active'),
      eq(accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
      eq(accountTokens.enabled, true),
    ))),
  )).run();
  return result.changes === 1;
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

async function loadProbeTargetsForAccount(context: ProbeAccountContext): Promise<ProbeTarget[]> {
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
      lastKnownAvailable: !!row.available,
      account: context.account,
      site: context.site,
    });
  }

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
    const tokenValue = String(row.account_tokens.token || '').trim();
    if (!tokenValue) continue;
    targets.push({
      kind: 'token',
      rowId: row.token_model_availability.id,
      tokenId: row.account_tokens.id,
      tokenRevision: row.account_tokens.revision,
      modelName: row.token_model_availability.modelName,
      tokenValue,
      lastKnownAvailable: !!row.token_model_availability.available,
      account: context.account,
      site: context.site,
    });
  }

  return targets;
}

const executor = createModelProbeExecutor<ProbeTarget>({
  async listAccountIds() {
    return (await db.select({ id: schema.accounts.id })
      .from(schema.accounts)
      .where(eq(schema.accounts.status, 'active'))
      .orderBy(asc(schema.accounts.id))
      .all()).map((row) => row.id);
  },
  async loadAccount(accountId) {
    const context = await loadActiveProbeAccountContext(accountId);
    return context && { siteId: context.site.id, loadTargets: () => loadProbeTargetsForAccount(context) };
  },
  claim(accountId) {
    if (!Number.isSafeInteger(accountId) || accountId <= 0 || probeAccountLeases.has(accountId)) return null;
    probeAccountLeases.add(accountId);
    return () => { probeAccountLeases.delete(accountId); };
  },
  probe: (target, signal) => probeRuntimeModel({
    site: target.site,
    account: target.account,
    modelName: target.modelName,
    timeoutMs: config.modelAvailabilityProbeTimeoutMs,
    tokenValue: target.kind === 'token' ? target.tokenValue : undefined,
    signal,
  }),
  write: updateProbeRow,
  rebuildRoutes: () => routeRefreshWorkflow.rebuildRoutesOnly(),
});

export function executeModelAvailabilityProbe(input: {
  accountId?: number;
  rebuildRoutes?: boolean;
  signal?: AbortSignal;
} = {}): Promise<ModelAvailabilityProbeExecutionResult> {
  return executor.execute({ ...input, concurrency: config.modelAvailabilityProbeConcurrency });
}

export function buildModelAvailabilityProbeTaskDedupeKey(accountId?: number | null): string {
  const normalizedAccountId = Number.isFinite(accountId as number) && Number(accountId) > 0
    ? Math.trunc(Number(accountId))
    : null;
  return normalizedAccountId
    ? `model-availability-probe-${normalizedAccountId}`
    : 'model-availability-probe-all';
}

export function queueModelAvailabilityProbeTask(input: {
  accountId?: number;
  title?: string;
}) {
  const accountId = Number.isFinite(input.accountId as number) ? Math.trunc(input.accountId as number) : null;
  const title = input.title || (accountId
    ? `探测模型可用性 #${accountId}`
    : '探测模型可用性');
  const dedupeKey = buildModelAvailabilityProbeTaskDedupeKey(accountId);

  return startBackgroundTask(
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
        const { outcome, rebuild, summary } = task.result as ModelAvailabilityProbeExecutionResult;
        if (outcome === 'cancelled') return `${title}已取消，已写入 ${summary.updatedRows} 项`;
        if (outcome === 'infrastructure_error') return `${title}中断，已确认写入 ${summary.updatedRows} 项，请核实其余结果`;
        if (rebuild === 'failed') return `${title}已写入 ${summary.updatedRows} 项，路由重建失败，请单独重建路由`;
        if (summary.failed) return `${title}存在部分失败，已写入 ${summary.updatedRows} 项`;
        return '';
      },
      failureMessage: (currentTask) => `${title}失败：${currentTask.error || '未知错误'}`,
    },
    async () => {
      const result = await executeModelAvailabilityProbe({ accountId: accountId ?? undefined });
      if (result.outcome === 'infrastructure_error' && !result.summary.updatedRows) {
        throw new Error('模型探测中断，未确认写入结果，请核实后再操作');
      }
      return result;
    },
  );
}

export function startModelAvailabilityProbeScheduler(intervalMs = config.modelAvailabilityProbeIntervalMs) {
  clearProbeSchedulerTimer();
  if (!config.modelAvailabilityProbeEnabled) {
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

function clearProbeSchedulerTimer() {
  if (probeSchedulerTimer) {
    clearInterval(probeSchedulerTimer);
    probeSchedulerTimer = null;
  }
}

export function stopModelAvailabilityProbeScheduler(): Promise<void> {
  clearProbeSchedulerTimer();
  return executor.stop();
}

export function __resetModelAvailabilityProbeExecutionStateForTests(): void {
  probeAccountLeases.clear();
}
