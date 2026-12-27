import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import type { MarketplaceAccount, MarketplaceModel } from '../shared/modelsMarketplace.js';
import {
  getCredentialModeFromExtraConfig,
  supportsDirectAccountRoutingConnection,
} from './accountExtraConfig.js';
import { isUsableAccountToken } from './accountTokenService.js';
import {
  isAccountTokenCurrentIdentity,
  isAccountTokenModelAllowed,
} from './accountTokenModelPolicy.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { fetchModelPricingCatalog, getCachedModelPricingCatalog } from './modelPricingService.js';
import {
  buildAccountModelContextLengthScope,
  getAllModelContextLengths,
} from './modelContextLengthCache.js';
import { normalizeTokenRouteMode } from '../../shared/tokenRouteContract.js';
import { matchesTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;
type Token = typeof schema.accountTokens.$inferSelect;

/** Known means evidence in discovery, manual configuration or a real pricing catalog. */
export async function getKnownModelsMarketplace(
  includePricing: boolean,
): Promise<MarketplaceModel[]> {
  const [accounts, accountAvailability, tokenAvailability, tokens, routes, routeSources]: [
    Array<{ accounts: Account; sites: Site }>,
    Array<typeof schema.modelAvailability.$inferSelect>,
    Array<typeof schema.tokenModelAvailability.$inferSelect>,
    Token[],
    Array<typeof schema.tokenRoutes.$inferSelect>,
    Array<typeof schema.routeGroupSources.$inferSelect>,
  ] = await Promise.all([
    db
      .select()
      .from(schema.accounts)
      .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
      .all(),
    db.select().from(schema.modelAvailability).all(),
    db.select().from(schema.tokenModelAvailability).all(),
    db.select().from(schema.accountTokens).all(),
    db.select().from(schema.tokenRoutes).all(),
    db.select().from(schema.routeGroupSources).all(),
  ]);
  const accountById = new Map(accounts.map((row) => [row.accounts.id, row]));
  const tokenById = new Map(tokens.map((token) => [token.id, token]));
  const models = new Map<string, MarketplaceModel>();
  const ensureModel = (name: string): MarketplaceModel => {
    const existing = models.get(name);
    if (existing) return existing;
    const model: MarketplaceModel = {
      name,
      accountCount: 0,
      tokenCount: 0,
      avgLatency: null,
      successRate: null,
      description: null,
      tags: [],
      supportedEndpointTypes: [],
      pricingSources: [],
      accounts: [],
      contextLength: null,
      contextSources: [],
      sources: [],
      availability: 'unavailable',
      routeIds: [],
    };
    models.set(name, model);
    return model;
  };
  const addAccount = (
    model: MarketplaceModel,
    account: Account,
    site: Site,
    available: boolean,
    latency: number | null,
  ): MarketplaceAccount => {
    const existing = model.accounts.find((row) => row.id === account.id);
    if (existing) {
      existing.available ||= available;
      if (latency !== null) existing.latency = Math.min(existing.latency ?? latency, latency);
      return existing;
    }
    const row: MarketplaceAccount = {
      id: account.id,
      site: site.name,
      siteId: site.id,
      siteUrl: site.url,
      platform: normalizePlatformAlias(site.platform),
      status: account.status ?? 'unknown',
      siteStatus: site.status ?? 'unknown',
      credentialMode: getCredentialModeFromExtraConfig(account.extraConfig) ?? 'auto',
      oauthProvider: getOauthInfoFromAccount(account)?.provider ?? null,
      username: account.username,
      latency,
      unitCost: account.unitCost,
      balance: account.balance,
      available,
      tokens: [],
    };
    model.accounts.push(row);
    const contextLength = getAllModelContextLengths(
      buildAccountModelContextLengthScope(account.id),
    ).get(model.name.toLowerCase());
    if (contextLength !== undefined)
      model.contextSources?.push({ accountId: account.id, contextLength });
    return row;
  };
  const tokenCanServe = (token: Token, account: Account, model: string) =>
    isUsableAccountToken(token) &&
    isAccountTokenCurrentIdentity(token, account) &&
    isAccountTokenModelAllowed(token.modelAllowlist, model);

  for (const row of tokenAvailability) {
    const token = tokenById.get(row.tokenId);
    if (!token) continue;
    const owner = accountById.get(token.accountId);
    if (!owner) continue;
    const model = ensureModel(row.modelName);
    if (!model.sources?.includes('token-discovery')) model.sources?.push('token-discovery');
    const available = row.available === true && tokenCanServe(token, owner.accounts, row.modelName);
    const account = addAccount(model, owner.accounts, owner.sites, available, row.latencyMs);
    account.tokens.push({
      id: token.id,
      name: token.name,
      isDefault: token.isDefault === true,
      enabled: token.enabled === true,
      available,
    });
  }
  for (const row of accountAvailability) {
    const owner = accountById.get(row.accountId);
    if (!owner) continue;
    const model = ensureModel(row.modelName);
    const source = row.isManual ? 'manual' : 'account-discovery';
    if (!model.sources?.includes(source)) model.sources?.push(source);
    const defaultCredential = tokens.find(
      (token) => token.accountId === row.accountId && token.token === owner.accounts.apiToken,
    );
    const directCredential =
      supportsDirectAccountRoutingConnection(owner.accounts) &&
      (!defaultCredential || tokenCanServe(defaultCredential, owner.accounts, row.modelName));
    const hasCredential =
      directCredential ||
      tokens.some(
        (token) =>
          token.accountId === row.accountId &&
          tokenCanServe(token, owner.accounts, row.modelName) &&
          tokenAvailability.some(
            (availability) =>
              availability.tokenId === token.id &&
              availability.modelName === row.modelName &&
              availability.available,
          ),
      );
    addAccount(
      model,
      owner.accounts,
      owner.sites,
      row.available === true && hasCredential,
      row.latencyMs,
    );
  }
  if (includePricing) {
    const catalogs = await Promise.all(
      accounts.map(async ({ accounts: account, sites: site }) => {
        const input = { account, site, modelName: '__metadata__', totalTokens: 0 };
        const catalog =
          account.status === 'active' && site.status === 'active'
            ? await fetchModelPricingCatalog(input)
            : getCachedModelPricingCatalog(input);
        return { account, site, catalog };
      }),
    );
    for (const { account, site, catalog } of catalogs) {
      for (const entry of catalog?.models ?? []) {
        const model = ensureModel(entry.modelName);
        if (!model.sources?.includes('pricing-catalog')) model.sources?.push('pricing-catalog');
        model.description ??= entry.modelDescription;
        model.tags = [...new Set([...model.tags, ...entry.tags])];
        model.supportedEndpointTypes = [
          ...new Set([...model.supportedEndpointTypes, ...entry.supportedEndpointTypes]),
        ];
        model.pricingSources.push({
          siteId: site.id,
          siteName: site.name,
          accountId: account.id,
          username: account.username,
          ownerBy: entry.ownerBy,
          enableGroups: entry.enableGroups,
          groupPricing: entry.groupPricing,
        });
      }
    }
  }
  const routeById = new Map(routes.map((route) => [route.id, route]));
  for (const model of models.values()) {
    model.accountCount = model.accounts.length;
    model.tokenCount = model.accounts.reduce((sum, account) => sum + account.tokens.length, 0);
    const latencies = model.accounts.flatMap((account) =>
      account.latency === null ? [] : [account.latency],
    );
    model.avgLatency = latencies.length
      ? Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length)
      : null;
    const contextLengths = (model.contextSources ?? []).map((source) => source.contextLength);
    model.contextLength = contextLengths.length ? Math.min(...contextLengths) : null;
    const canServe = model.accounts.some(
      (account) =>
        account.available && account.status === 'active' && account.siteStatus === 'active',
    );
    const disabled = model.accounts.some(
      (account) =>
        account.status !== 'active' ||
        account.siteStatus !== 'active' ||
        account.tokens.some((token) => !token.enabled),
    );
    model.availability = canServe ? 'connected' : disabled ? 'disabled' : 'unavailable';
    model.routeIds = routes
      .filter((route) => {
        if (normalizeTokenRouteMode(route.routeMode) !== 'explicit_group')
          return (
            matchesTokenRouteModelPattern(model.name, route.modelPattern) ||
            route.displayName === model.name
          );
        return (
          route.displayName === model.name ||
          routeSources.some((source) => {
            if (source.groupRouteId !== route.id) return false;
            const origin = routeById.get(source.sourceRouteId);
            return (
              origin !== undefined && matchesTokenRouteModelPattern(model.name, origin.modelPattern)
            );
          })
        );
      })
      .map((route) => route.id);
  }
  return [...models.values()].sort(
    (a, b) => b.accountCount - a.accountCount || a.name.localeCompare(b.name),
  );
}
