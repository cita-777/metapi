import { z } from 'zod';
import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { isRetiredOAuthProvider, retiredCredential } from './retiredUpstreamOwnership.js';
import { configUrlText } from '../contracts/sharedPayloadSchemas.js';
import { parseRouteRoutingConfig } from './routeRoutingPreset.js';

const id = z.number().int().positive();
const nullableText = z.string().nullable().optional();
const jsonText = z.string().refine((value) => { try { JSON.parse(value); return true; } catch { return false; } }, 'JSON 文本无效').nullable().optional();
const base = z.object({ id }).passthrough();
const account = base.extend({ siteId: id, accessToken: z.string(), identityRevision: id.optional(), extraConfig: jsonText });
const token = base.extend({ accountId: id, name: z.string(), token: z.string(), modelAllowlist: z.string().refine((value) => { try { const list: unknown = JSON.parse(value); return Array.isArray(list) && list.length > 0 && list.every((item) => typeof item === 'string' && item.trim().length > 0); } catch { return false; } }, '令牌模型白名单无效').nullable().optional(), revision: id.optional(), accountIdentityRevision: id.optional(), identityStatus: z.enum(['active', 'quarantined']).optional() });
const route = base.extend({ modelPattern: z.string().min(1), routingConfig: z.string().refine((value) => parseRouteRoutingConfig(value) !== null, '路由策略快照无效').nullable().optional() });
const channel = base.extend({ routeId: id, accountId: id, tokenId: id.nullable().optional(), oauthRouteUnitId: id.nullable().optional(), sortOrder: z.number().int().optional(), enabled: z.boolean().optional() });
const identityOperation = z.object({
  operationKey: z.string().min(1), resourceId: id, beforeIdentity: z.string(), afterIdentity: z.string(),
  result: z.string(), createdAt: z.string(),
}).strict();
const sectionSchema = z.object({
  sites: z.array(base.extend({ name: z.string(), url: configUrlText.url(), platform: z.string().min(1), maxConcurrency: z.number().int().min(0).optional() })),
  accounts: z.array(account), accountTokens: z.array(token), tokenRoutes: z.array(route), routeChannels: z.array(channel),
  siteApiEndpoints: z.array(base.extend({ siteId: id, url: configUrlText.url() })).optional(),
  routeGroupSources: z.array(base.extend({ groupRouteId: id, sourceRouteId: id })),
  oauthRouteUnits: z.array(base.extend({ siteId: id, name: z.string(), provider: z.string(), strategy: z.enum(['round_robin', 'stick_until_unavailable']).optional() })).optional(),
  oauthRouteUnitMembers: z.array(base.extend({ unitId: id, accountId: id })).optional(),
  identityOperations: z.array(z.union([
    identityOperation.extend({ resourceType: z.enum(['account', 'token', 'model-key']), expectedRevision: id }),
    identityOperation.extend({ resourceType: z.literal('site-model-key'), expectedRevision: z.literal(0) }),
  ])).optional(),
  siteDisabledModels: z.array(z.object({ siteId: id, modelName: z.string().min(1) })).optional(),
  manualModels: z.array(z.object({ accountId: id, modelName: z.string().min(1) })).optional(),
  downstreamApiKeys: z.array(z.object({ name: z.string(), key: z.string().min(1), supportedModels: nullableText, allowedRouteIds: nullableText }).passthrough()).optional(),
}).passthrough();

export function validateBackupAccountsSection(input: unknown): void {
  const parsed = sectionSchema.safeParse(input);
  if (!parsed.success) throw new Error(`账号备份校验失败：${parsed.error.issues[0]?.path.join('.')} ${parsed.error.issues[0]?.message}`);
  const section = parsed.data;
  if (section.sites.some((site) => isRetiredPlatform(site.platform))
    || section.accounts.some((row) => retiredCredential(row))
    || section.oauthRouteUnits?.some((unit) => isRetiredOAuthProvider(unit.provider))
    || section.identityOperations?.some((operation) => [operation.beforeIdentity, operation.afterIdentity]
      .some((snapshot) => isRetiredOAuthProvider(parseRecordOrEmpty(snapshot).provider)))) {
    throw new Error('备份包含已停止支持的上游平台');
  }
  for (const [name, rows] of Object.entries({ sites: section.sites, accounts: section.accounts, accountTokens: section.accountTokens, tokenRoutes: section.tokenRoutes, routeChannels: section.routeChannels })) {
    if (new Set(rows.map((row) => row.id)).size !== rows.length) throw new Error(`账号备份 ${name} 存在重复 ID`);
  }
  const sites = new Set(section.sites.map((row) => row.id));
  const accounts = new Map(section.accounts.map((row) => [row.id, row]));
  const tokens = new Map(section.accountTokens.map((row) => [row.id, row]));
  const routes = new Set(section.tokenRoutes.map((row) => row.id));
  const units = new Set((section.oauthRouteUnits ?? []).map((row) => row.id));
  if (section.accounts.some((row) => !sites.has(row.siteId))) throw new Error('账号备份引用不存在的站点');
  if (section.accountTokens.some((row) => !accounts.has(row.accountId))) throw new Error('令牌备份引用不存在的账号');
  if (section.routeChannels.some((row) => !routes.has(row.routeId) || !accounts.has(row.accountId) || (row.tokenId != null && (!tokens.has(row.tokenId) || (row.enabled !== false && tokens.get(row.tokenId)?.accountId !== row.accountId))) || (section.oauthRouteUnits !== undefined && row.oauthRouteUnitId != null && !units.has(row.oauthRouteUnitId)))) throw new Error('通道备份引用无效的路由、账号、令牌或 OAuth 路由单元');
  if (section.routeGroupSources.some((row) => !routes.has(row.groupRouteId) || !routes.has(row.sourceRouteId))) throw new Error('路由组备份引用不存在的路由');
  if ((section.oauthRouteUnits ?? []).some((row) => !sites.has(row.siteId)) || (section.oauthRouteUnitMembers ?? []).some((row) => !units.has(row.unitId) || !accounts.has(row.accountId))) throw new Error('OAuth 路由单元备份引用无效');
}
