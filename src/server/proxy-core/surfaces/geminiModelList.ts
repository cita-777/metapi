import { createHash, randomUUID } from 'node:crypto';
import { and, eq, inArray } from 'drizzle-orm';
import { Headers, type RequestInit } from 'undici';
import { isExactTokenRouteModelPattern } from '../../../shared/tokenRoutePatterns.js';
import { db, schema } from '../../db/index.js';
import { supportsPublicGeminiModelList } from '../../services/channelProtocolSupport.js';
import { createModelPermissionChecker, isModelAllowedByPolicyOrAllowedRoutes } from '../../services/downstreamApiKeyService.js';
import type { DownstreamRoutingPolicy } from '../../services/downstreamPolicyTypes.js';
import { resolveChannelProxyUrl, withSiteRecordProxyRequestInit } from '../../services/siteProxy.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { isRecord } from '../../shared/values.js';
import { isSearchPseudoModel } from './modelsSurface.js';

type Selected = NonNullable<Awaited<ReturnType<typeof tokenRouter.selectChannel>>>;
type ListSource = { model: string; selected: Selected; init?: RequestInit; identity: string };
type LocalPage = { names: readonly string[]; offset: number };
type NextPage = { baseUrl: string; upstreamToken: string } | LocalPage;
type Page = {
  apiVersion: string;
  keyId: number | null;
  model: string;
  channelId: number;
  accountId: number;
  source: string;
  expiresAt: number;
} & NextPage;

function prepareListSource(model: string, selected: Selected): ListSource {
  const init = supportsPublicGeminiModelList(selected.site.platform)
    ? withSiteRecordProxyRequestInit(selected.site, {
      method: 'GET', headers: { 'x-goog-api-key': selected.tokenValue },
    }, resolveChannelProxyUrl(selected.site, selected.account.extraConfig))
    : undefined;
  // 站点可覆盖所选凭据。复核和发送共用最终请求头，游标只保留来源摘要。
  const identity = createHash('sha256').update(JSON.stringify([
    selected.site.id, selected.site.platform, selected.channel.oauthRouteUnitId, selected.account.id, selected.account.identityRevision,
    selected.token?.id, selected.token?.revision, selected.tokenValue,
    ...(init ? [new Headers(init.headers).get('x-goog-api-key')] : []),
  ])).digest('hex');
  return { model, selected, init, identity };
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
      apiVersion: string, keyId: number | null, { model, selected, identity }: ListSource,
      next: NextPage,
    ) {
      const token = randomUUID();
      if (pages.size >= 1024) pages.delete(pages.keys().next().value!);
      pages.set(token, {
        apiVersion, keyId, model, channelId: selected.channel.id, accountId: selected.account.id, source: identity,
        expiresAt: Date.now() + 10 * 60_000, ...next,
      });
      return token;
    },
  };
}

async function discoveredModels(names?: string[]): Promise<string[]> {
  const rows: Array<{ modelName: string }> = await db.select({ modelName: schema.modelAvailability.modelName })
    .from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      eq(schema.modelAvailability.available, true),
      names ? inArray(schema.modelAvailability.modelName, names) : undefined,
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
): Promise<ListSource | null> {
  if (page) {
    if (forcedChannelId !== null && page.channelId !== forcedChannelId) return null;
    if (!await isModelAllowedByPolicyOrAllowedRoutes(page.model, policy)) return null;
    const selected = await tokenRouter.selectPreferredChannel(
      page.model, page.channelId, policy, excludeChannelIds, { pinnedAccountId: page.accountId },
    );
    if (!selected) return null;
    const source = prepareListSource(page.model, selected);
    return source.identity === page.source ? source : null;
  }
  if (forcedChannelId === null) {
    if (!candidates.length) return null;
    const source = await tokenRouter.selectModelListSource(candidates, policy, excludeChannelIds, supportsPublicGeminiModelList);
    return source && prepareListSource(source.model, source.selected);
  }
  for (const model of candidates) {
    const selected = await tokenRouter.selectPreferredChannel(model, forcedChannelId, policy, excludeChannelIds, { forced: true });
    if (selected) return prepareListSource(model, selected);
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

async function currentLocalNames(names: string[], policy: DownstreamRoutingPolicy) {
  const unlisted = names.filter((name) => !policy.supportedModels.includes(name));
  if (!unlisted.length) return names;
  const configured = await tokenRouter.getConfiguredModelNames(unlisted, policy);
  const missing = new Set(unlisted.filter((name) => !configured.has(name)));
  if (!missing.size) return names;
  for (const name of await discoveredModels([...missing])) missing.delete(name);
  return names.filter((name) => !missing.has(name));
}

export async function readRouteAwareGeminiModels(
  candidates: string[], policy: DownstreamRoutingPolicy, pageSize: number, page?: LocalPage,
) {
  const visible = modelVisibility(policy);
  let names = page?.names;
  if (!names) {
    const initial: string[] = [];
    const all = new Set([...candidates, ...await discoveredModels()]);
    for (const name of [...all].sort()) {
      if (await visible(name)) initial.push(name);
    }
    names = initial;
  }
  // 先按首页的名称顺序确定页界，再复核这一页。过滤掉的名称仍占原位置。
  const offset = page?.offset ?? 0;
  const end = Math.min(offset + (pageSize || names.length), names.length);
  const models: Array<{ name: string; displayName: string }> = [];
  // 下游可省略 pageSize，分批限制 IN 查询的参数个数。
  for (let index = offset; index < end; index += 500) {
    const batch = names.slice(index, Math.min(index + 500, end));
    for (const name of page ? await currentLocalNames(batch, policy) : batch) {
      if (!page || await visible(name)) models.push({ name: 'models/' + name, displayName: name });
    }
  }
  return { models, next: end < names.length ? { names, offset: end } : undefined };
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
