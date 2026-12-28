import { globalSearchQuerySchema, globalSearchResultSchema, type GlobalSearchQuery, type GlobalSearchResult } from '../../shared/adminDataContract.js';
import { containsModelCredential, sanitizeDisplayText, withAdminDataErrors } from './adminDataSupport.js';
import { platformForSearch } from './sitePlatformAliases.js';
import { and, desc, eq, inArray, or, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { db, runtimeDbDialect, schema, type RuntimeDbDialect } from '../db/index.js';
import {
  getAccountDisplayMetadata,
  hasOauthProvider,
  isApiKeyConnection,
  supportsDirectAccountRoutingConnection,
} from './accountExtraConfig.js';
import { ACCOUNT_TOKEN_VALUE_STATUS_READY } from './accountTokenService.js';
import { isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { activeRouteOwner } from './routeCandidateEligibility.js';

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
type ModelRow = {
  id: number;
  modelName: string;
  siteId: number;
  accountId: number;
  tokenId: number; // 直连用 0 排在同账号的令牌之前，三库对 NULL 的默认排序不同。
  modelAllowlist: string | null;
};
type DirectAccount = Pick<Account, 'id' | 'accessToken' | 'apiToken' | 'oauthProvider' | 'extraConfig'>;
type ModelMatch = GlobalSearchResult['models'][number];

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

const MODEL_PAGE_SIZE = 256;

function modelPage(tx: typeof db, query: string, cursor?: ModelRow): Promise<ModelRow[]> {
  const { tokenModelAvailability, modelAvailability, accountTokens, accounts, sites } = schema;
  // 搜索忽略大小写，聚合和翻页必须按原名区分。游标只传编号，避免疑似凭据进入下一次查询的参数。
  const modelKey = (name: SQLWrapper) => runtimeDbDialect === 'mysql' ? sql`cast(${name} as binary)` : name;
  const source = cursor?.tokenId === 0 ? modelAvailability : tokenModelAvailability;
  const lastName = cursor && tx.select({ name: modelKey(source.modelName) }).from(source).where(eq(source.id, cursor.id));
  const after = (name: SQLWrapper, accountId: SQLWrapper, tokenId: SQLWrapper) => cursor && sql`
    (${modelKey(name)}, ${accounts.siteId}, ${accountId}, ${tokenId})
      > (${lastName}, ${cursor.siteId}, ${cursor.accountId}, ${cursor.tokenId})`;

  // CROSS JOIN 固定 SQLite 的查表顺序，coalesce 避免优先走 available 索引。
  // 这样两边都能从模型名索引继续读，避免每一页都重新关联、排序全部候选。
  const tokens = tx.select({
    id: tokenModelAvailability.id,
    modelName: tokenModelAvailability.modelName,
    siteId: accounts.siteId,
    accountId: accountTokens.accountId,
    tokenId: tokenModelAvailability.tokenId,
    modelAllowlist: accountTokens.modelAllowlist,
  })
    .from(tokenModelAvailability)
    .crossJoin(accountTokens)
    .crossJoin(accounts)
    .crossJoin(sites)
    .where(and(
      eq(tokenModelAvailability.tokenId, accountTokens.id),
      eq(accountTokens.accountId, accounts.id),
      eq(accounts.siteId, sites.id),
      after(tokenModelAvailability.modelName, accountTokens.accountId, tokenModelAvailability.tokenId),
      buildContainsIgnoreCaseCondition(tokenModelAvailability.modelName, query),
      sql`coalesce(${tokenModelAvailability.available}, false) = true`,
      eq(accountTokens.enabled, true),
      eq(accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY),
      eq(accountTokens.identityStatus, 'active'),
      eq(accountTokens.accountIdentityRevision, accounts.identityRevision),
      activeRouteOwner(),
    ));
  const direct = tx.select({
    id: modelAvailability.id,
    modelName: modelAvailability.modelName,
    siteId: accounts.siteId,
    accountId: modelAvailability.accountId,
    tokenId: sql`0`,
    modelAllowlist: sql`null`,
  })
    .from(modelAvailability)
    .crossJoin(accounts)
    .crossJoin(sites)
    .where(and(
      eq(modelAvailability.accountId, accounts.id),
      eq(accounts.siteId, sites.id),
      after(modelAvailability.modelName, modelAvailability.accountId, sql`0`),
      buildContainsIgnoreCaseCondition(modelAvailability.modelName, query),
      sql`coalesce(${modelAvailability.available}, false) = true`,
      activeRouteOwner(),
    ));
  return tokens.unionAll(direct)
    .orderBy(modelKey(sql`model_name`), sql`site_id`, sql`account_id`, sql`token_id`)
    .limit(MODEL_PAGE_SIZE).all();
}

async function directAccountIds(tx: typeof db, rows: ModelRow[]) {
  const ids = new Set(rows.filter(row => row.tokenId === 0).map(row => row.accountId));
  if (!ids.size) return ids;
  const { accounts } = schema;
  const owners: DirectAccount[] = await tx.select({
    id: accounts.id,
    accessToken: accounts.accessToken,
    apiToken: accounts.apiToken,
    oauthProvider: accounts.oauthProvider,
    extraConfig: accounts.extraConfig,
  }).from(accounts).where(inArray(accounts.id, [...ids])).all();
  return new Set(owners.filter(supportsDirectAccountRoutingConnection).map(account => account.id));
}

/** 两种来源按模型、站点、账号连续排列，跨页只保留当前模型的计数和已完成的前几名。 */
function searchModels(query: string, limit: number): Promise<ModelMatch[]> {
  return db.transaction(async (tx: typeof db) => {
    const best: ModelMatch[] = [];
    let current: ModelMatch | undefined;
    let previous: ModelRow | undefined;
    const finishModel = () => {
      if (!current) return;
      best.push(current);
      best.sort((a, b) => b.accountCount - a.accountCount || b.tokenCount - a.tokenCount || a.name.localeCompare(b.name));
      if (best.length > limit) best.pop();
    };
    let cursor: ModelRow | undefined;
    for (;;) {
      const page = await modelPage(tx, query, cursor);
      cursor = page.at(-1);
      const visible = page.filter(row => !containsModelCredential(row.modelName)
        && isAccountTokenModelAllowed(row.modelAllowlist, row.modelName));
      const direct = await directAccountIds(tx, visible);
      for (const row of visible) {
        if (row.tokenId === 0 && !direct.has(row.accountId)) continue;
        if (current?.name !== row.modelName) {
          finishModel();
          current = { name: row.modelName, accountCount: 0, tokenCount: 0, siteCount: 0 };
          previous = undefined;
        }
        if (previous?.siteId !== row.siteId) current.siteCount++;
        if (previous?.accountId !== row.accountId) current.accountCount++;
        // 同一令牌和模型只有一条可用性记录。
        if (row.tokenId !== 0) current.tokenCount++;
        previous = row;
      }
      if (page.length < MODEL_PAGE_SIZE) break;
    }
    finishModel();
    return best;
  }, { isolationLevel: 'repeatable read' });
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
