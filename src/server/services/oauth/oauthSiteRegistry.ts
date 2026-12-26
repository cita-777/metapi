import { errorMessage } from '../../shared/errors.js';
import { normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { and, eq, sql } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { insertAndGetById } from '../../db/insertHelpers.js';
import { listOAuthProviderDefinitions, type OAuthProviderDefinition } from './providers.js';

/** 管理视图、授权准备和重绑共同使用同一提供方的完整地址。 */
export function matchesOauthProviderSite(
  site: Pick<typeof schema.sites.$inferSelect, 'platform' | 'url'>,
  definition: OAuthProviderDefinition,
): boolean {
  return normalizePlatformAlias(site.platform) === definition.site.platform
    && stripTrailingSlashes(site.url) === stripTrailingSlashes(definition.site.url);
}

export function findOauthProviderForSite(site: Pick<typeof schema.sites.$inferSelect, 'platform' | 'url'>) {
  return listOAuthProviderDefinitions().find((definition) => matchesOauthProviderSite(site, definition));
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!error) return false;
  const message = errorMessage(error);
  const normalized = message.toLowerCase();
  return normalized.includes('unique')
    || normalized.includes('duplicate')
    || normalized.includes('constraint failed');
}

async function getNextSiteSortOrder(): Promise<number> {
  const row = await db.select({
    maxSortOrder: sql<number>`COALESCE(MAX(${schema.sites.sortOrder}), -1)`,
  }).from(schema.sites).get();
  return (row?.maxSortOrder ?? -1) + 1;
}

export async function ensureOauthProviderSite(definition: OAuthProviderDefinition) {
  const existing = await db.select().from(schema.sites).where(and(
    eq(schema.sites.platform, definition.site.platform),
    eq(schema.sites.url, definition.site.url),
  )).get();
  if (existing) return existing;

  try {
    return await insertAndGetById<typeof schema.sites.$inferSelect>({
      table: schema.sites,
      idColumn: schema.sites.id,
      values: {
        name: definition.site.name,
        url: definition.site.url,
        platform: definition.site.platform,
        status: 'active',
        useSystemProxy: false,
        isPinned: false,
        globalWeight: 1,
        sortOrder: await getNextSiteSortOrder(),
      },
      insertErrorMessage: `创建 OAuth 提供方站点失败：${definition.site.platform}`,
      loadErrorMessage: `读取已创建的 OAuth 提供方站点失败：${definition.site.platform}`,
    });
  } catch (error) {
    if (!isUniqueConstraintError(error)) throw error;
    const recovered = await db.select().from(schema.sites).where(and(
      eq(schema.sites.platform, definition.site.platform),
      eq(schema.sites.url, definition.site.url),
    )).get();
    if (recovered) return recovered;
    throw error;
  }
}

export async function ensureOauthProviderSitesExist(): Promise<void> {
  const definitions = listOAuthProviderDefinitions();
  for (const definition of definitions) {
    await ensureOauthProviderSite(definition);
  }
}
