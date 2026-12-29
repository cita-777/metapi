import { and, eq } from 'drizzle-orm';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { requiresManagedAccountTokens } from './accountExtraConfig.js';
import { ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';
import { isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { fetchModelPricingCatalog } from './modelPricingService.js';
import { containsModelCredential, sanitizeDisplayText } from './adminDataSupport.js';

export async function readModelTokenCandidates() {
  const resolveTokenGroupLabel = (
    tokenGroup: string | null,
    tokenName: string | null,
  ): string | null => {
    const explicit = (tokenGroup || "").trim();
    if (explicit) return explicit;

    const name = (tokenName || "").trim();
    if (!name) return null;
    const normalized = name.toLowerCase();
    if (
      normalized === "default" ||
      normalized === "默认" ||
      /^default($|[-_\s])/.test(normalized)
    ) {
      return "default";
    }
    if (/^token-\d+$/.test(normalized)) return null;
    return name;
  };

  const globalAllowedModels = new Set(
    config.globalAllowedModels
      .map((m) => m.toLowerCase().trim())
      .filter(Boolean),
  );

  const allowed = (name: string) => name && !containsModelCredential(name)
    && (!globalAllowedModels.size || globalAllowedModels.has(name.toLowerCase()));

  const rows = await db
    .select()
    .from(schema.tokenModelAvailability)
    .innerJoin(
      schema.accountTokens,
      eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id),
    )
    .innerJoin(
      schema.accounts,
      eq(schema.accountTokens.accountId, schema.accounts.id),
    )
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(
      and(
        eq(schema.tokenModelAvailability.available, true),
        eq(schema.accountTokens.enabled, true),
        eq(schema.accountTokens.identityStatus, 'active'),
        eq(schema.accountTokens.accountIdentityRevision, schema.accounts.identityRevision),
        eq(
          schema.accountTokens.valueStatus,
          ACCOUNT_TOKEN_VALUE_STATUS_READY,
        ),
        eq(schema.accounts.status, "active"),
        eq(schema.sites.status, "active"),
      ),
    )
    .all();
  const availableModelRows: Array<
    Pick<typeof schema.accounts.$inferSelect, 'username' | 'siteId' | 'accessToken' | 'apiToken' | 'extraConfig'>
    & { accountId: number; siteName: string; modelName: string }
  > = await db
    .select({
      modelName: schema.modelAvailability.modelName,
      accountId: schema.accounts.id,
      username: schema.accounts.username,
      siteId: schema.sites.id,
      siteName: schema.sites.name,
      accessToken: schema.accounts.accessToken,
      apiToken: schema.accounts.apiToken,
      extraConfig: schema.accounts.extraConfig,
    })
    .from(schema.modelAvailability)
    .innerJoin(
      schema.accounts,
      eq(schema.modelAvailability.accountId, schema.accounts.id),
    )
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(
      and(
        eq(schema.modelAvailability.available, true),
        eq(schema.accounts.status, "active"),
        eq(schema.sites.status, "active"),
      ),
    )
    .all();

  const result: Record<
    string,
    Array<{
      accountId: number;
      tokenId: number;
      tokenName: string;
      isDefault: boolean;
      username: string | null;
      siteId: number;
      siteName: string;
    }>
  > = Object.create(null);
  const coveredAccountModelSet = new Set<string>();
  const coveredGroupsByAccountModel = new Map<
    string,
    Map<string, string>
  >();
  const unknownGroupCoverageByAccountModel = new Set<string>();
  const modelsWithoutToken: Record<
    string,
    Array<{
      accountId: number;
      username: string | null;
      siteId: number;
      siteName: string;
    }>
  > = Object.create(null);
  const modelsMissingTokenGroups: Record<
    string,
    Array<{
      accountId: number;
      username: string | null;
      siteId: number;
      siteName: string;
      missingGroups: string[];
      requiredGroups: string[];
      availableGroups: string[];
      groupCoverageUncertain?: boolean;
    }>
  > = Object.create(null);
  let hasAnyTokenGroupSignals = false;

  for (const row of rows) {
    const modelName = (row.token_model_availability.modelName || "").trim();
    if (!allowed(modelName) || !isAccountTokenModelAllowed(row.account_tokens.modelAllowlist, modelName)) continue;
    const accountModelKey = `${row.accounts.id}::${modelName.toLowerCase()}`;
    coveredAccountModelSet.add(accountModelKey);

    const resolvedTokenGroup = resolveTokenGroupLabel(
      row.account_tokens.tokenGroup,
      row.account_tokens.name,
    );
    if (resolvedTokenGroup) {
      hasAnyTokenGroupSignals = true;
      if (!coveredGroupsByAccountModel.has(accountModelKey)) {
        coveredGroupsByAccountModel.set(
          accountModelKey,
          new Map<string, string>(),
        );
      }
      const groupKey = resolvedTokenGroup.toLowerCase();
      if (
        !coveredGroupsByAccountModel.get(accountModelKey)!.has(groupKey)
      ) {
        coveredGroupsByAccountModel
          .get(accountModelKey)!
          .set(groupKey, sanitizeDisplayText(resolvedTokenGroup));
      }
    } else {
      unknownGroupCoverageByAccountModel.add(accountModelKey);
    }

    if (!result[modelName]) result[modelName] = [];
    if (
      result[modelName].some(
        (item) => item.tokenId === row.account_tokens.id,
      )
    )
      continue;
    result[modelName].push({
      accountId: row.accounts.id,
      tokenId: row.account_tokens.id,
      tokenName: sanitizeDisplayText(row.account_tokens.name),
      isDefault: !!row.account_tokens.isDefault,
      username: sanitizeDisplayText(row.accounts.username),
      siteId: row.sites.id,
      siteName: sanitizeDisplayText(row.sites.name),
    });
  }

  for (const row of availableModelRows) {
    if (!requiresManagedAccountTokens(row)) continue;
    const modelName = (row.modelName || "").trim();
    if (!allowed(modelName)) continue;
    const coverageKey = `${row.accountId}::${modelName.toLowerCase()}`;
    if (coveredAccountModelSet.has(coverageKey)) continue;
    if (!modelsWithoutToken[modelName]) modelsWithoutToken[modelName] = [];
    if (
      modelsWithoutToken[modelName].some(
        (item) => item.accountId === row.accountId,
      )
    )
      continue;
    modelsWithoutToken[modelName].push({
      accountId: row.accountId,
      username: sanitizeDisplayText(row.username),
      siteId: row.siteId,
      siteName: sanitizeDisplayText(row.siteName),
    });
  }

  const accountIdsForGroupHints = new Set(
    availableModelRows
      .filter((row) => requiresManagedAccountTokens(row))
      .map((row) => row.accountId),
  );
  const requiredGroupsByAccountModel = new Map<
    string,
    Map<string, string>
  >();
  const hasPotentialGroupHints =
    hasAnyTokenGroupSignals || unknownGroupCoverageByAccountModel.size > 0;

  if (hasPotentialGroupHints && accountIdsForGroupHints.size > 0) {
    const accountRows: Array<{
      accounts: typeof schema.accounts.$inferSelect;
      sites: typeof schema.sites.$inferSelect;
    }> = await db
      .select()
      .from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .where(
        and(
          eq(schema.accounts.status, "active"),
          eq(schema.sites.status, "active"),
        ),
      )
      .all();

    const metadataResults = await Promise.all(
      accountRows
        .filter((row) => accountIdsForGroupHints.has(row.accounts.id))
        .map(async (row) => {
          try {
            const catalog = await fetchModelPricingCatalog({
              site: {
                id: row.sites.id,
                url: row.sites.url,
                platform: normalizePlatformAlias(row.sites.platform),
              },
              account: {
                id: row.accounts.id,
                identityRevision: row.accounts.identityRevision,
                accessToken: row.accounts.accessToken,
                apiToken: row.accounts.apiToken,
                extraConfig: row.accounts.extraConfig,
              },
              modelName: "__metadata__",
              totalTokens: 0,
            });
            return { accountId: row.accounts.id, catalog };
          } catch {
            return {
              accountId: row.accounts.id,
              catalog: null as Awaited<
                ReturnType<typeof fetchModelPricingCatalog>
              >,
            };
          }
        }),
    );

    for (const result of metadataResults) {
      if (!result.catalog) continue;
      for (const model of result.catalog.models) {
        const modelName = (model.modelName || "").trim();
        if (!allowed(modelName)) continue;
        const groups = new Map<string, string>();
        for (const rawGroup of model.enableGroups || []) {
          const group = String(rawGroup || "").trim();
          if (!group) continue;
          const groupKey = group.toLowerCase();
          if (!groups.has(groupKey)) groups.set(groupKey, sanitizeDisplayText(group));
        }
        if (groups.size === 0) continue;
        requiredGroupsByAccountModel.set(
          `${result.accountId}::${modelName.toLowerCase()}`,
          groups,
        );
      }
    }
  }

  for (const row of availableModelRows) {
    if (!requiresManagedAccountTokens(row)) continue;
    const modelName = (row.modelName || "").trim();
    if (!allowed(modelName)) continue;
    const accountModelKey = `${row.accountId}::${modelName.toLowerCase()}`;

    const requiredGroups =
      requiredGroupsByAccountModel.get(accountModelKey);
    if (!requiredGroups || requiredGroups.size === 0) continue;

    const availableGroups =
      coveredGroupsByAccountModel.get(accountModelKey) ||
      new Map<string, string>();
    const missingGroups = Array.from(requiredGroups.entries())
      .filter(([groupKey]) => !availableGroups.has(groupKey))
      .map(([, label]) => label);
    if (missingGroups.length === 0) continue;

    if (!modelsMissingTokenGroups[modelName])
      modelsMissingTokenGroups[modelName] = [];
    if (
      modelsMissingTokenGroups[modelName].some(
        (item) => item.accountId === row.accountId,
      )
    )
      continue;
    const hintRow = {
      accountId: row.accountId,
      username: sanitizeDisplayText(row.username),
      siteId: row.siteId,
      siteName: sanitizeDisplayText(row.siteName),
      missingGroups: missingGroups.sort((a, b) => a.localeCompare(b)),
      requiredGroups: Array.from(requiredGroups.values()).sort((a, b) =>
        a.localeCompare(b),
      ),
      availableGroups: Array.from(availableGroups.values()).sort((a, b) =>
        a.localeCompare(b),
      ),
    } as {
      accountId: number;
      username: string | null;
      siteId: number;
      siteName: string;
      missingGroups: string[];
      requiredGroups: string[];
      availableGroups: string[];
      groupCoverageUncertain?: boolean;
    };
    if (unknownGroupCoverageByAccountModel.has(accountModelKey)) {
      hintRow.groupCoverageUncertain = true;
    }
    modelsMissingTokenGroups[modelName].push(hintRow);
  }

  return { models: result, modelsWithoutToken, modelsMissingTokenGroups };
}
