import { globalSearchQuerySchema, globalSearchResultSchema, type GlobalSearchQuery } from '../../shared/adminDataContract.js';
import { containsModelCredential, sanitizeDisplayText, withAdminDataErrors } from './adminDataSupport.js';
import { platformForSearch } from './sitePlatformAliases.js';
import { and, desc, eq, or, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { db, runtimeDbDialect, schema, type RuntimeDbDialect } from '../db/index.js';
import {
  getAccountDisplayMetadata,
  hasOauthProvider,
  isApiKeyConnection,
  supportsDirectAccountRoutingConnection,
} from './accountExtraConfig.js';
import { ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';

type Account = typeof schema.accounts.$inferSelect;
type AccountToken = typeof schema.accountTokens.$inferSelect;
type CheckinLog = typeof schema.checkinLogs.$inferSelect;
type ProxyLog = typeof schema.proxyLogs.$inferSelect;
type Site = typeof schema.sites.$inferSelect;

// 下面几组字段会原样进入响应，只放搜索结果显示和跳转需要的列。
const siteFields = { id: schema.sites.id, name: schema.sites.name, url: schema.sites.url };
const tokenFields = {
  id: schema.accountTokens.id,
  accountId: schema.accountTokens.accountId,
  name: schema.accountTokens.name,
  tokenGroup: schema.accountTokens.tokenGroup,
};
const checkinLogFields = {
  id: schema.checkinLogs.id,
  accountId: schema.checkinLogs.accountId,
  status: schema.checkinLogs.status,
  message: schema.checkinLogs.message,
  createdAt: schema.checkinLogs.createdAt,
};
const proxyLogFields = {
  id: schema.proxyLogs.id,
  modelRequested: schema.proxyLogs.modelRequested,
  status: schema.proxyLogs.status,
  latencyMs: schema.proxyLogs.latencyMs,
  createdAt: schema.proxyLogs.createdAt,
};

// 含凭据，只在服务端用来判断连接类型，必须经过投影才能返回。
const accountRowFields = {
  id: schema.accounts.id,
  username: schema.accounts.username,
  status: schema.accounts.status,
  balance: schema.accounts.balance,
  accessToken: schema.accounts.accessToken,
  oauthProvider: schema.accounts.oauthProvider,
  extraConfig: schema.accounts.extraConfig,
};

type AccountRow = {
  account: Pick<Account, keyof typeof accountRowFields>;
  siteName: string;
};
type TokenRow = {
  token: Pick<AccountToken, keyof typeof tokenFields>;
  account: Pick<Account, 'username' | 'accessToken' | 'extraConfig'>;
  siteName: string;
};
type CheckinLogRow = {
  log: Pick<CheckinLog, keyof typeof checkinLogFields>;
  username: string | null;
};
type TokenModelRow = { modelName: string; tokenId: number; accountId: number; siteId: number };
type DirectModelRow = {
  modelName: string;
  siteId: number;
  account: Pick<Account, 'id' | 'accessToken' | 'apiToken' | 'oauthProvider' | 'extraConfig'>;
};

function resolveSegment(account: Pick<Account, 'accessToken' | 'extraConfig'>): 'session' | 'apikey' {
  return isApiKeyConnection(account) ? 'apikey' : 'session';
}

function projectAccount({ account, siteName }: AccountRow) {
  return {
    id: account.id,
    username: sanitizeDisplayText(account.username),
    displayName: sanitizeDisplayText(getAccountDisplayMetadata(account.extraConfig).displayName.trim() || null),
    status: account.status,
    balance: account.balance,
    isOauth: hasOauthProvider(account),
    segment: resolveSegment(account),
    site: { name: sanitizeDisplayText(siteName) },
  };
}

function escapeLikePattern(value: string): string {
  return value.replaceAll('!', '!!').replaceAll('%', '!%').replaceAll('_', '!_');
}

export function buildContainsIgnoreCaseCondition(expression: SQLWrapper, query: string): SQL {
  // Postgres 的 LIKE 区分大小写，所以两边都转小写。查询词也交给数据库转：SQLite 的 lower 只处理 ASCII，在这里先转会让非 ASCII 大写字母匹配不上。
  const escaped = `%${escapeLikePattern(query)}%`;
  return sql`lower(${expression}) like lower(${escaped}) escape '!'`;
}

export function buildExtraConfigStringField(
  key: 'displayName' | 'credentialMode',
  dialect: RuntimeDbDialect = runtimeDbDialect,
): SQL {
  if (dialect === 'postgres') {
    const prop = sql.raw(`'${key}'`);
    return sql`case when jsonb_typeof((${schema.accounts.extraConfig})::jsonb -> ${prop}) = 'string' then (${schema.accounts.extraConfig})::jsonb ->> ${prop} end`;
  }
  const path = sql.raw(`'$.${key}'`);
  // 嵌套 CASE 保证外层 json_valid 拦截非法文本，避免旧数据触发 json_extract 报错。
  if (dialect === 'mysql') {
    return sql`case when json_valid(${schema.accounts.extraConfig}) = 1 then case when json_type(json_extract(${schema.accounts.extraConfig}, ${path})) = 'STRING' then json_unquote(json_extract(${schema.accounts.extraConfig}, ${path})) end end`;
  }
  return sql`case when json_valid(${schema.accounts.extraConfig}) = 1 then case when json_type(${schema.accounts.extraConfig}, ${path}) = 'text' then json_extract(${schema.accounts.extraConfig}, ${path}) end end`;
}

export function buildApiKeyConnectionCondition(dialect: RuntimeDbDialect = runtimeDbDialect): SQL {
  const credentialMode = sql`coalesce(lower(trim(${buildExtraConfigStringField('credentialMode', dialect)})), '')`;
  return sql`(${credentialMode} = 'apikey' or (${credentialMode} <> 'session' and trim(coalesce(${schema.accounts.accessToken}, '')) = ''))`;
}

function matchSitePlatform(query: string) {
  return or(
    buildContainsIgnoreCaseCondition(schema.sites.platform, query),
    buildContainsIgnoreCaseCondition(platformForSearch(schema.sites.platform), query),
  );
}

function matchesApiKeyDisplayLabel(query: string): boolean {
  const normalized = query.toLowerCase().replace(/\s+/g, ' ');
  return ['apikey', 'api key', 'api-key'].some((keyword) => normalized.includes(keyword));
}

function selectAccounts(condition: SQL | undefined, limit: number): Promise<AccountRow[]> {
  return db.select({ account: accountRowFields, siteName: schema.sites.name }).from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(condition)
    .limit(limit)
    .all();
}

async function searchAccounts(query: string, limit: number) {
  const named = await selectAccounts(
    buildContainsIgnoreCaseCondition(buildExtraConfigStringField('displayName'), query),
    limit,
  );
  if (named.length >= limit) {
    return named.slice(0, limit).map(projectAccount);
  }

  const matched = await selectAccounts(or(
    buildContainsIgnoreCaseCondition(schema.accounts.username, query),
    buildContainsIgnoreCaseCondition(schema.sites.name, query),
    matchSitePlatform(query),
  ), limit);

  const apiKeyLabelled = matchesApiKeyDisplayLabel(query)
    ? await selectAccounts(buildApiKeyConnectionCondition(), limit)
    : [];

  // 自定义名称是用户自己起的，命中时排在按站点名或平台匹配到的连接前面。
  const unique = new Map([...named, ...matched, ...apiKeyLabelled].map((row) => [row.account.id, row]));
  return [...unique.values()].slice(0, limit).map(projectAccount);
}

function searchSites(query: string, limit: number): Promise<Pick<Site, keyof typeof siteFields>[]> {
  return db.select(siteFields).from(schema.sites)
    .where(or(
      buildContainsIgnoreCaseCondition(schema.sites.name, query),
      buildContainsIgnoreCaseCondition(schema.sites.url, query),
      matchSitePlatform(query),
    ))
    .limit(limit)
    .all();
}

async function searchAccountTokens(query: string, limit: number) {
  const rows: TokenRow[] = await db.select({
    token: tokenFields,
    account: {
      username: schema.accounts.username,
      accessToken: schema.accounts.accessToken,
      extraConfig: schema.accounts.extraConfig,
    },
    siteName: schema.sites.name,
  }).from(schema.accountTokens)
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(or(
      buildContainsIgnoreCaseCondition(schema.accountTokens.name, query),
      buildContainsIgnoreCaseCondition(schema.accountTokens.tokenGroup, query),
      buildContainsIgnoreCaseCondition(schema.accounts.username, query),
      buildContainsIgnoreCaseCondition(schema.sites.name, query),
      matchSitePlatform(query),
    ))
    .orderBy(desc(schema.accountTokens.updatedAt))
    .limit(limit)
    .all();
  return rows.map(({ token, account, siteName }) => ({
    ...token, name: sanitizeDisplayText(token.name), tokenGroup: sanitizeDisplayText(token.tokenGroup),
    account: { username: sanitizeDisplayText(account.username), segment: resolveSegment(account) },
    site: { name: sanitizeDisplayText(siteName) },
  }));
}

async function searchCheckinLogs(query: string, limit: number) {
  const rows: CheckinLogRow[] = await db
    .select({ log: checkinLogFields, username: schema.accounts.username })
    .from(schema.checkinLogs)
    .innerJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .where(buildContainsIgnoreCaseCondition(schema.checkinLogs.message, query))
    .orderBy(desc(schema.checkinLogs.createdAt))
    .limit(limit)
    .all();
  return rows.map(({ log, username }) => ({
    ...log, message: sanitizeDisplayText(log.message), account: { username: sanitizeDisplayText(username) },
  }));
}

function searchProxyLogs(query: string, limit: number): Promise<Pick<ProxyLog, keyof typeof proxyLogFields>[]> {
  return db.select(proxyLogFields).from(schema.proxyLogs)
    .where(buildContainsIgnoreCaseCondition(schema.proxyLogs.modelRequested, query))
    .orderBy(desc(schema.proxyLogs.createdAt))
    .limit(limit)
    .all();
}

/** 只统计当前可以参与路由的模型。 */
async function searchModels(query: string, limit: number) {
  const tokenRows: TokenModelRow[] = await db.select({
    modelName: schema.tokenModelAvailability.modelName,
    tokenId: schema.accountTokens.id,
    accountId: schema.accounts.id,
    siteId: schema.sites.id,
  })
    .from(schema.tokenModelAvailability)
    .innerJoin(schema.accountTokens, eq(schema.tokenModelAvailability.tokenId, schema.accountTokens.id))
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      buildContainsIgnoreCaseCondition(schema.tokenModelAvailability.modelName, query),
      eq(schema.tokenModelAvailability.available, true),
      eq(schema.accountTokens.enabled, true),
      eq(schema.accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
      eq(schema.accountTokens.identityStatus, 'active'),
      eq(schema.accountTokens.accountIdentityRevision, schema.accounts.identityRevision),
      eq(schema.accounts.status, 'active'),
      eq(schema.sites.status, 'active'),
    ))
    .limit(limit * 20)
    .all();
  const directRows: DirectModelRow[] = await db.select({
    modelName: schema.modelAvailability.modelName,
    siteId: schema.sites.id,
    account: {
      id: schema.accounts.id,
      accessToken: schema.accounts.accessToken,
      apiToken: schema.accounts.apiToken,
      oauthProvider: schema.accounts.oauthProvider,
      extraConfig: schema.accounts.extraConfig,
    },
  })
    .from(schema.modelAvailability)
    .innerJoin(schema.accounts, eq(schema.modelAvailability.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(and(
      buildContainsIgnoreCaseCondition(schema.modelAvailability.modelName, query),
      eq(schema.modelAvailability.available, true),
      eq(schema.accounts.status, 'active'),
      eq(schema.sites.status, 'active'),
    ))
    .limit(limit * 20)
    .all();

  const models = new Map<string, { tokenIds: Set<number>; accountIds: Set<number>; siteIds: Set<number> }>();
  const collect = (modelName: string, accountId: number, siteId: number, tokenId?: number) => {
    if (containsModelCredential(modelName)) return;
    const entry = models.get(modelName) ?? { tokenIds: new Set(), accountIds: new Set(), siteIds: new Set() };
    models.set(modelName, entry);
    entry.accountIds.add(accountId);
    entry.siteIds.add(siteId);
    if (tokenId !== undefined) entry.tokenIds.add(tokenId);
  };
  for (const row of tokenRows) collect(row.modelName, row.accountId, row.siteId, row.tokenId);
  for (const row of directRows) {
    if (supportsDirectAccountRoutingConnection(row.account)) collect(row.modelName, row.account.id, row.siteId);
  }

  return [...models]
    .map(([name, entry]) => ({
      name,
      accountCount: entry.accountIds.size,
      tokenCount: entry.tokenIds.size,
      siteCount: entry.siteIds.size,
    }))
    .sort((a, b) =>
      b.accountCount - a.accountCount || b.tokenCount - a.tokenCount || a.name.localeCompare(b.name))
    .slice(0, limit);
}

export async function searchManagementRecords(input: { query?: string; limit?: number }) {
  const query = typeof input.query === 'string' ? input.query.trim() : '';
  if (!query) {
    return { accounts: [], accountTokens: [], sites: [], checkinLogs: [], proxyLogs: [], models: [] };
  }
  const rawLimit = typeof input.limit === 'number' && Number.isFinite(input.limit) && input.limit > 0
    ? input.limit
    : 20;
  const limit = Math.min(Math.ceil(rawLimit / 6), 10);
  return {
    accounts: await searchAccounts(query, limit),
    accountTokens: await searchAccountTokens(query, limit),
    sites: (await searchSites(query, limit)).map(row => ({
      ...row, name: sanitizeDisplayText(row.name), url: sanitizeDisplayText(row.url),
    })),
    checkinLogs: await searchCheckinLogs(query, limit),
    proxyLogs: (await searchProxyLogs(query, limit)).map(row => ({
      ...row, modelRequested: sanitizeDisplayText(row.modelRequested),
    })),
    models: await searchModels(query, limit),
  };
}

export async function queryGlobalSearch(input: GlobalSearchQuery) {
  const query = globalSearchQuerySchema.parse(input);
  return withAdminDataErrors(async () => globalSearchResultSchema.parse(await searchManagementRecords(query)));
}
