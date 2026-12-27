import { randomUUID } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import { isExactTokenRouteModelPattern } from '../../../shared/tokenRoutePatterns.js';
import { db, schema } from '../../db/index.js';
import { supportsPublicGeminiModelList } from '../../services/channelProtocolSupport.js';
import { createModelPermissionChecker, isModelAllowedByPolicyOrAllowedRoutes } from '../../services/downstreamApiKeyService.js';
import type { DownstreamRoutingPolicy } from '../../services/downstreamPolicyTypes.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { isRecord } from '../../shared/values.js';
import { isSearchPseudoModel } from './modelsSurface.js';

type Selected = NonNullable<Awaited<ReturnType<typeof tokenRouter.selectChannel>>>;
type Page = {
  apiVersion: string;
  keyId: number | null;
  model: string;
  channelId: number;
  source: string;
  expiresAt: number;
} & ({ baseUrl: string; upstreamToken: string } | { offset: number });

function sourceIdentity(selected: Selected) {
  return JSON.stringify([
    selected.site.id, selected.site.platform, selected.account.id, selected.account.identityRevision,
    selected.token?.id, selected.token?.revision,
  ]);
}

/** 只向客户端暴露随机游标。上游 token 受下游密钥、账号身份、通道和实际 API 地址约束。 */
export function createGeminiModelPages() {
  const pages = new Map<string, Page>();
  return {
    read(token: string, apiVersion: string, keyId: number | null): Page | undefined {
      const page = pages.get(token);
      if (page && page.expiresAt > Date.now() && page.apiVersion === apiVersion && page.keyId === keyId) return page;
    },
    save(
      apiVersion: string, keyId: number | null, model: string, selected: Selected,
      next: { baseUrl: string; upstreamToken: string } | { offset: number },
    ) {
      const token = randomUUID();
      if (pages.size >= 1024) pages.delete(pages.keys().next().value!);
      pages.set(token, {
        apiVersion, keyId, model, channelId: selected.channel.id, source: sourceIdentity(selected),
        expiresAt: Date.now() + 10 * 60_000, ...next,
      });
      return token;
    },
  };
}

async function discoveredModels(): Promise<string[]> {
  const rows: Array<{ modelName: string }> = await db.select({ modelName: schema.modelAvailability.modelName })
    .from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      eq(schema.modelAvailability.available, true),
      eq(schema.accounts.status, 'active'),
      eq(schema.sites.status, 'active'),
    ))
    .all();
  return rows.map((row) => row.modelName.trim());
}

function isConcreteModel(name: string) {
  return isExactTokenRouteModelPattern(name) && !isSearchPseudoModel(name);
}

export async function geminiListCandidates(policy: DownstreamRoutingPolicy) {
  const routes = await tokenRouter.getAvailableModels(policy, { includeChannelSourceModels: true });
  const discovered = routes.some((name) => !isExactTokenRouteModelPattern(name)) ? await discoveredModels() : [];
  const names = new Set([...routes, ...policy.supportedModels, ...discovered]);
  const allowed = createModelPermissionChecker(policy);
  const candidates: string[] = [];
  for (const name of names) {
    if (isConcreteModel(name) && await allowed(name)) candidates.push(name);
  }
  return candidates;
}

export async function selectGeminiListSource(
  candidates: string[], policy: DownstreamRoutingPolicy, excludeChannelIds: number[],
  forcedChannelId: number | null, page?: Page,
): Promise<{ model: string; selected: Selected } | null> {
  if (page && forcedChannelId !== null && page.channelId !== forcedChannelId) return null;
  if (page && !await isModelAllowedByPolicyOrAllowedRoutes(page.model, policy)) return null;
  const preferred = page?.channelId ?? forcedChannelId;
  if (preferred === null) {
    if (!candidates.length) return null;
    return tokenRouter.selectModelListSource(candidates, policy, excludeChannelIds, supportsPublicGeminiModelList);
  }
  for (const model of candidates) {
    const selected = await tokenRouter.selectPreferredChannel(model, preferred, policy, excludeChannelIds);
    if (selected && (!page || sourceIdentity(selected) === page.source)) return { model, selected };
  }
  return null;
}

function modelVisibility(policy: DownstreamRoutingPolicy) {
  const allowed = createModelPermissionChecker(policy);
  return async (model: string) => {
    if (!isConcreteModel(model) || !await allowed(model)) return false;
    return (await tokenRouter.explainSelection(model, [], policy)).selectedChannelId != null;
  };
}

export async function readRouteAwareGeminiModels(candidates: string[], policy: DownstreamRoutingPolicy) {
  const names = new Set([...candidates, ...await discoveredModels()]);
  const visible = modelVisibility(policy);
  const models: Array<{ name: string; displayName: string }> = [];
  for (const name of [...names].sort()) {
    if (await visible(name)) models.push({ name: 'models/' + name, displayName: name });
  }
  return models;
}

export async function filterGeminiListedModels(payload: unknown, policy: DownstreamRoutingPolicy) {
  if (!isRecord(payload) || (payload.models !== undefined && !Array.isArray(payload.models))
    || (!Array.isArray(payload.models) && typeof payload.nextPageToken !== 'string')) {
    throw new Error('Invalid Gemini model list');
  }
  const visible = modelVisibility(policy);
  const models: Record<string, unknown>[] = [];
  for (const item of payload.models ?? []) {
    if (!isRecord(item) || typeof item.name !== 'string') continue;
    const name = item.name.trim().replace(/^models\//, '');
    if (await visible(name)) models.push(item);
  }
  return { models, nextPageToken: typeof payload.nextPageToken === 'string' ? payload.nextPageToken : '' };
}
