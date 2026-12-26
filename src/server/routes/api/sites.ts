import { projectManagementSite } from '../../services/managementResourceProjection.js';
import { FastifyInstance } from 'fastify';
import { db, schema } from '../../db/index.js';
import { and, eq } from 'drizzle-orm';
import { detectSite } from '../../services/siteDetector.js';
import { getSub2ApiSubscriptionFromExtraConfig, hasOauthProvider } from '../../services/accountExtraConfig.js';
import {
  parseSiteBatchPayload,
  parseSiteCreatePayload,
  parseSiteDetectPayload,
  parseSiteDisabledModelsPayload,
  parseOauthSiteRestorePayload,
  parseSiteUpdatePayload,
} from '../../contracts/siteRoutePayloads.js';
import { probeSiteModels } from '../../services/modelService.js';
import { sharedOAuthSiteMessage, siteHasOAuthAccounts } from '../../services/siteWriteScope.js';
import { detectSiteCheckin } from '../../services/checkinDetectionService.js';
import { listCheckinPresets } from '../../services/checkinPresets/index.js';
import {
  attachSiteApiEndpoints,
  batchUpdateSiteConfigurations,
  createSiteConfiguration,
  deleteSiteConfiguration,
  replaceSiteDisabledModels,
  isSiteBatchAction,
  loadSiteWithApiEndpoints,
  restoreOauthProviderSite,
  updateSiteConfiguration,
} from '../../services/siteConfigurationService.js';

function sseWrite(raw: import('http').ServerResponse, event: string, data: unknown) {
  try { raw.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); } catch { /* ignore */ }
}

const siteConfigurationErrorStatus = {
  invalid: 400,
  'not-found': 404,
  conflict: 409,
  duplicate: 409,
  undetected: 400,
  'create-failed': 500,
} as const;

type SiteModelNameRow = { modelName: string };

type SiteSubscriptionAggregate = {
  activeCount: number;
  totalUsedUsd: number;
  totalMonthlyLimitUsd: number | null;
  totalRemainingUsd: number | null;
  nextExpiresAt: string | null;
  planNames: string[];
  updatedAt: number | null;
};

function roundMetric(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

function pickEarlierIsoDate(current?: string | null, next?: string | null): string | null {
  if (!current) return next || null;
  if (!next) return current;
  const currentMs = Date.parse(current);
  const nextMs = Date.parse(next);
  if (!Number.isFinite(currentMs)) return next;
  if (!Number.isFinite(nextMs)) return current;
  return nextMs < currentMs ? next : current;
}

function aggregateSiteSubscription(
  current: SiteSubscriptionAggregate | undefined,
  extraConfig?: string | null,
): SiteSubscriptionAggregate | undefined {
  const stored = getSub2ApiSubscriptionFromExtraConfig(extraConfig);
  if (!stored) return current;

  const planNames = new Set(current?.planNames || []);
  let totalMonthlyLimitUsd = current?.totalMonthlyLimitUsd ?? null;
  let nextExpiresAt = current?.nextExpiresAt ?? null;

  for (const item of stored.subscriptions) {
    if (item.groupName) planNames.add(item.groupName);
    if (typeof item.monthlyLimitUsd === 'number' && Number.isFinite(item.monthlyLimitUsd)) {
      totalMonthlyLimitUsd = roundMetric((totalMonthlyLimitUsd ?? 0) + item.monthlyLimitUsd);
    }
    nextExpiresAt = pickEarlierIsoDate(nextExpiresAt, item.expiresAt);
  }

  const totalUsedUsd = roundMetric((current?.totalUsedUsd || 0) + stored.totalUsedUsd);
  const totalRemainingUsd = totalMonthlyLimitUsd == null
    ? null
    : roundMetric(Math.max(0, totalMonthlyLimitUsd - totalUsedUsd));

  return {
    activeCount: (current?.activeCount || 0) + stored.activeCount,
    totalUsedUsd,
    totalMonthlyLimitUsd,
    totalRemainingUsd,
    nextExpiresAt,
    planNames: Array.from(planNames),
    updatedAt: Math.max(current?.updatedAt || 0, stored.updatedAt || 0) || null,
  };
}

function parseSiteId(value: string): number {
  return /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : Number.NaN;
}

async function readSiteAccountSummaries(siteId?: number) {
  const accountRows = await db.select({
    siteId: schema.accounts.siteId,
    balance: schema.accounts.balance,
    oauthProvider: schema.accounts.oauthProvider,
    extraConfig: schema.accounts.extraConfig,
  }).from(schema.accounts).where(siteId === undefined ? undefined : eq(schema.accounts.siteId, siteId)).all();
  const summaries = new Map<number, { accountCount: number; oauthAccountCount: number; totalBalance: number; subscriptionSummary?: SiteSubscriptionAggregate }>();
  for (const row of accountRows) {
    const previous = summaries.get(row.siteId);
    summaries.set(row.siteId, {
      accountCount: (previous?.accountCount ?? 0) + 1,
      oauthAccountCount: (previous?.oauthAccountCount ?? 0) + Number(hasOauthProvider(row)),
      totalBalance: roundMetric((previous?.totalBalance ?? 0) + Number(row.balance || 0)),
      subscriptionSummary: aggregateSiteSubscription(previous?.subscriptionSummary, row.extraConfig),
    });
  }
  return summaries;
}

export async function sitesRoutes(app: FastifyInstance) {
  // List all sites
  app.get<{ Querystring: { view?: string } }>('/api/sites', async (request, reply) => {
    const siteRows: Array<typeof schema.sites.$inferSelect> = await db.select().from(schema.sites).all();
    const siteRowsWithApiEndpoints = await attachSiteApiEndpoints(siteRows);
    const summaries = await readSiteAccountSummaries();

    if (request.query.view === 'management') {
      reply.header('Cache-Control', 'no-store');
      return siteRowsWithApiEndpoints.map((site) => projectManagementSite({
        ...site,
        totalBalance: summaries.get(site.id)?.totalBalance ?? 0,
        accountCount: summaries.get(site.id)?.accountCount ?? 0,
        oauthAccountCount: summaries.get(site.id)?.oauthAccountCount ?? 0,
      }));
    }
    return siteRowsWithApiEndpoints.map((site) => ({
      ...site,
      oauthAccountCount: summaries.get(site.id)?.oauthAccountCount ?? 0,
      totalBalance: summaries.get(site.id)?.totalBalance ?? 0,
      subscriptionSummary: summaries.get(site.id)?.subscriptionSummary ?? null,
    }));
  });

  app.get('/api/sites/checkin-presets', async () => listCheckinPresets());

  app.post<{ Params: { id: string } }>('/api/sites/:id/checkin-detect', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) return reply.code(400).send({ error: '站点编号无效' });
    const result = await detectSiteCheckin(id, { force: true });
    if (!result.success) return reply.code(result.statusCode).send({ error: result.error });
    return result.detection;
  });

  app.get<{ Params: { id: string }; Querystring: { view?: string } }>('/api/sites/:id', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
      return reply.code(400).send({ error: '站点 ID 无效' });
    }
    const site = await loadSiteWithApiEndpoints(id);
    if (!site) {
      return reply.code(404).send({ error: '没有找到这个站点，请刷新页面' });
    }
    if (request.query.view === 'management') {
      const summary = (await readSiteAccountSummaries(id)).get(id);
      reply.header('Cache-Control', 'no-store');
      return projectManagementSite({ ...site, totalBalance: summary?.totalBalance ?? 0, accountCount: summary?.accountCount ?? 0, oauthAccountCount: summary?.oauthAccountCount ?? 0 });
    }
    return site;
  });

  // Add a site
  app.post<{ Body: unknown; Querystring: { view?: string } }>('/api/sites', async (request, reply) => {
    const parsed = parseSiteCreatePayload(request.body);
    if (!parsed.success) return reply.code(400).send({ error: parsed.error });
    const result = await createSiteConfiguration(parsed.data);
    if (!result.success) return reply.code(siteConfigurationErrorStatus[result.reason]).send({
      error: result.error,
      reason: result.reason,
      ...(result.existingSiteId ? { existingSiteId: result.existingSiteId } : {}),
    });
    if (request.query.view === 'management') return { success: true, id: result.data.id };
    return result.data;
  });

  // Update a site
  app.put<{ Params: { id: string }; Body: unknown; Querystring: { view?: string; scope?: string } }>('/api/sites/:id', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    const { scope } = request.query;
    if (scope !== undefined && scope !== 'oauth' && scope !== 'ordinary') {
      return reply.code(400).send({ error: '站点请求参数无效' });
    }
    const parsed = scope === 'oauth' ? parseOauthSiteRestorePayload(request.body) : parseSiteUpdatePayload(request.body);
    if (!parsed.success) return reply.code(400).send({ error: parsed.error });
    const result = scope === 'oauth'
      ? await restoreOauthProviderSite(id)
      : await updateSiteConfiguration(id, parsed.data, scope === 'ordinary');
    if (!result.success) return reply.code(siteConfigurationErrorStatus[result.reason]).send({ error: result.error, reason: result.reason });
    if (scope === 'oauth' || request.query.view === 'management') return { success: true, id: result.data.id };
    return result.data;
  });

  // Delete a site
  app.delete<{ Params: { id: string }; Querystring: { scope?: string } }>('/api/sites/:id', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    const deleted = await deleteSiteConfiguration(id, request.query.scope === 'ordinary');
    if (!deleted) return reply.code(409).send({ error: sharedOAuthSiteMessage });
    return { success: true };
  });

  app.post<{ Body: unknown; Querystring: { scope?: string } }>('/api/sites/batch', async (request, reply) => {
    const parsedBody = parseSiteBatchPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ message: parsedBody.error });
    }

    const ids = parsedBody.data.ids ?? [];
    const action = (parsedBody.data.action ?? '').trim();
    if (ids.length === 0) {
      return reply.code(400).send({ message: '请先选择要操作的站点' });
    }
    if (!isSiteBatchAction(action)) {
      return reply.code(400).send({ message: '不支持的批量操作类型' });
    }
    return batchUpdateSiteConfigurations(ids, action, request.query.scope === 'ordinary');
  });

  // Get disabled models for a site
  app.get<{ Params: { id: string } }>('/api/sites/:id/disabled-models', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: '站点 ID 无效' });
    }
    const existingSite = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: '没有找到这个站点，请刷新页面' });
    }
    const rows = await db.select({ modelName: schema.siteDisabledModels.modelName })
      .from(schema.siteDisabledModels)
      .where(eq(schema.siteDisabledModels.siteId, id))
      .all() as SiteModelNameRow[];
    return { siteId: id, models: rows.map((r) => r.modelName) };
  });

  // Update disabled models for a site (full replace)
  app.put<{ Params: { id: string }; Body: unknown; Querystring: { scope?: string } }>('/api/sites/:id/disabled-models', async (request, reply) => {
    const parsedBody = parseSiteDisabledModelsPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ error: parsedBody.error });
    }

    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: '站点 ID 无效' });
    }
    const existingSite = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: '没有找到这个站点，请刷新页面' });
    }
    const rawModels = parsedBody.data.models;
    if (!Array.isArray(rawModels)) {
      return reply.code(400).send({ error: '模型列表必须是字符串数组' });
    }
    const models = rawModels
      .filter((m): m is string => typeof m === 'string')
      .map((m) => m.trim())
      .filter((m) => m.length > 0);
    const uniqueModels = Array.from(new Set(models));
    const saved = await replaceSiteDisabledModels(id, uniqueModels, request.query.scope === 'ordinary');
    if (!saved) return reply.code(409).send({ error: sharedOAuthSiteMessage });
    return { siteId: id, models: uniqueModels };
  });

  // Get all discovered models for a site (from model_availability and token_model_availability)
  app.get<{ Params: { id: string } }>('/api/sites/:id/available-models', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: '站点 ID 无效' });
    }
    const existingSite = await db.select().from(schema.sites).where(eq(schema.sites.id, id)).get();
    if (!existingSite) {
      return reply.code(404).send({ error: '没有找到这个站点，请刷新页面' });
    }

    // Get models from model_availability (account-level)
    const accountModels = await db.select({ modelName: schema.modelAvailability.modelName })
      .from(schema.modelAvailability)
      .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
      .where(
        and(
          eq(schema.accounts.siteId, id),
          eq(schema.modelAvailability.available, true),
        ),
      )
      .all() as SiteModelNameRow[];

    // Get models from token_model_availability (token-level)
    const tokenModels = await db.select({ modelName: schema.tokenModelAvailability.modelName })
      .from(schema.tokenModelAvailability)
      .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .where(
        and(
          eq(schema.accounts.siteId, id),
          eq(schema.tokenModelAvailability.available, true),
        ),
      )
      .all() as SiteModelNameRow[];

    const models = Array.from(new Set([
      ...accountModels.map((r) => r.modelName.trim()),
      ...tokenModels.map((r) => r.modelName.trim()),
    ])).filter((m) => m.length > 0).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));

    return { siteId: id, models };
  });

  // Manually probe site models now (one-shot JSON)
  app.post<{ Params: { id: string }; Body: unknown; Querystring: { scope?: string } }>('/api/sites/:id/probe-now', async (request, reply) => {
    const id = parseSiteId(request.params.id);
    if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
    if (Number.isNaN(id)) {
      return reply.code(400).send({ error: '站点 ID 无效' });
    }
    if (request.query.scope === 'ordinary' && await siteHasOAuthAccounts(id)) {
      return reply.code(409).send({ error: sharedOAuthSiteMessage });
    }
    const body = request.body as Record<string, unknown> | null;
    const accountId = typeof body?.accountId === 'number' && Number.isSafeInteger(body.accountId) && body.accountId > 0 ? body.accountId : undefined;
    if (body?.accountId !== undefined && accountId === undefined) return reply.code(400).send({ error: '连接 ID 无效' });
    const scope = body?.scope === 'all' ? 'all' : body?.scope === 'single' ? 'single' : undefined;
    const modelName = typeof body?.modelName === 'string' ? body.modelName.trim() : undefined;
    const parsedThresholdBody = Number(body?.latencyThresholdMs ?? 0);
    const latencyThresholdMsBody = Number.isFinite(parsedThresholdBody) && parsedThresholdBody > 0 ? Math.trunc(parsedThresholdBody) : undefined;
    const result = await probeSiteModels(id, {
      scope, modelName, accountId, latencyThresholdMs: latencyThresholdMsBody,
      ordinaryOnly: request.query.scope === 'ordinary',
    });
    if (!result.success) {
      return reply.code(result.conflict === 'shared_site' ? 409 : 422).send({ error: result.error });
    }
    return result;
  });

  // Streaming probe via SSE
  app.get<{ Params: { id: string }; Querystring: { siteScope?: string; scope?: string; modelName?: string; latencyThresholdMs?: string } }>(
    '/api/sites/:id/probe-stream',
    async (request, reply) => {
      const id = parseSiteId(request.params.id);
      if (!Number.isSafeInteger(id)) return reply.code(400).send({ error: '站点 ID 无效' });
      const q = request.query;
      if ((q.siteScope !== undefined && q.siteScope !== 'ordinary') || (q.scope !== undefined && q.scope !== 'all' && q.scope !== 'single')) {
        return reply.code(400).send({ error: '站点请求参数无效' });
      }
      const ordinaryOnly = q.siteScope === 'ordinary';
      if (ordinaryOnly && await siteHasOAuthAccounts(id)) {
        return reply.code(409).send({ error: sharedOAuthSiteMessage });
      }
      reply.hijack();
      reply.raw.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
      });

      const scope = q.scope;
      const modelName = q.modelName?.trim() || undefined;
      const parsedThreshold = parseInt(q.latencyThresholdMs ?? '', 10);
      const latencyThresholdMs = Number.isFinite(parsedThreshold) && parsedThreshold > 0 ? parsedThreshold : undefined;

      // Propagate client disconnect to the probe worker pool
      const probeAbort = new AbortController();
      reply.raw.on('close', () => probeAbort.abort());

      try {
        const result = await probeSiteModels(id, { scope, modelName, latencyThresholdMs, ordinaryOnly, signal: probeAbort.signal }, (ev) => {
          sseWrite(reply.raw, ev.type, ev);
        });
        if (!probeAbort.signal.aborted) {
          sseWrite(reply.raw, 'complete', result);
        }
      } catch (err: any) {
        sseWrite(reply.raw, 'error', { message: err?.message || '探测失败' });
      }
      reply.raw.end();
    },
  );

  // Detect platform for a URL
  app.post<{ Body: unknown }>('/api/sites/detect', async (request, reply) => {
    const parsedBody = parseSiteDetectPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ error: parsedBody.error });
    }

    const result = await detectSite(parsedBody.data.url);
    if (!result) return reply.code(400).send({ error: '无法自动识别平台类型，请手动选择', reason: 'undetected' });
    return result;
  });
}
