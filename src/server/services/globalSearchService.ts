import { setImmediate } from 'node:timers/promises';
import { globalSearchQuerySchema, globalSearchResultSchema, type GlobalSearchQuery, type GlobalSearchResult } from '../../shared/adminDataContract.js';
import { containsModelCredential, sanitizeDisplayText, withAdminDataErrors } from './adminDataSupport.js';
import { platformForSearch } from './sitePlatformAliases.js';
import { and, desc, eq, gt, inArray, or, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { db, runtimeDbDialect, schema, withReadSnapshot, type RuntimeDbDialect } from '../db/index.js';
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
type Candidate = { id: number; ownerId: number; name: string | null };
type Source = 'token' | 'direct';

// 分别按两张可用性表的主键前进。先确定本批，再按主键核对资格，不能让关联顺序、
// 同名组大小或 MySQL 对名称的排序规则影响翻页。游标只携带数字，不回传疑似凭据。
function modelPage(tx: typeof db, source: Source, query: string, cursor?: number): Promise<Candidate[]> {
  const table = source === 'token' ? schema.tokenModelAvailability : schema.modelAvailability;
  const ownerId = source === 'token' ? schema.tokenModelAvailability.tokenId : schema.modelAvailability.accountId;
  const after = cursor === undefined ? undefined : gt(table.id, cursor);
  const match = and(eq(table.available, true), buildContainsIgnoreCaseCondition(table.modelName, query));
  // SQLite 是同步驱动。即便关键词完全没有命中，每次也最多扫描一批就让出事件循环。
  const sqlite = runtimeDbDialect === 'sqlite';
  const name = sqlite ? sql`case when ${match} then ${table.modelName} end` : table.modelName;
  return tx.select({ id: table.id, ownerId, name }).from(table)
    .where(sqlite ? after : and(after, match)).orderBy(table.id).limit(MODEL_PAGE_SIZE).all();
}

type Owner = { accountId: number; siteId: number; modelAllowlist: string | null };

async function modelOwners(tx: typeof db, source: Source, ids: number[]): Promise<Map<number, Owner>> {
  const { accountTokens, accounts, sites } = schema;
  if (source === 'direct') {
    const rows: Array<DirectAccount & { siteId: number }> = await tx.select({
      id: accounts.id, siteId: accounts.siteId, accessToken: accounts.accessToken, apiToken: accounts.apiToken,
      oauthProvider: accounts.oauthProvider, extraConfig: accounts.extraConfig,
    }).from(accounts).innerJoin(sites, eq(accounts.siteId, sites.id))
      .where(and(inArray(accounts.id, ids), activeRouteOwner())).all();
    return new Map(rows.filter(supportsDirectAccountRoutingConnection).map(row => [
      row.id, { accountId: row.id, siteId: row.siteId, modelAllowlist: null },
    ]));
  }
  const rows: Array<Owner & { id: number }> = await tx.select({
    id: accountTokens.id, accountId: accounts.id, siteId: accounts.siteId, modelAllowlist: accountTokens.modelAllowlist,
  }).from(accountTokens)
    .innerJoin(accounts, eq(accountTokens.accountId, accounts.id))
    .innerJoin(sites, eq(accounts.siteId, sites.id))
    .where(and(
      inArray(accountTokens.id, ids), eq(accountTokens.enabled, true),
      eq(accountTokens.valueStatus, ACCOUNT_TOKEN_VALUE_STATUS_READY), eq(accountTokens.identityStatus, 'active'),
      eq(accountTokens.accountIdentityRevision, accounts.identityRevision), activeRouteOwner(),
    )).all();
  return new Map(rows.map(row => [row.id, row]));
}

async function searchModels(query: string, limit: number, signal?: AbortSignal): Promise<ModelMatch[]> {
  // 原名按 JS 字符串精确分组。只保留去重所需的编号，不累积原始行、凭据或令牌策略。
  const groups = new Map<string, { accounts: Set<number>; sites: Set<number>; tokens: number }>();
  await withReadSnapshot(async tx => {
    for (const source of ['token', 'direct'] as const) {
      let cursor: number | undefined;
      for (;;) {
        signal?.throwIfAborted();
        const page = await modelPage(tx, source, query, cursor);
        signal?.throwIfAborted();
        const visible = page.filter((row): row is Candidate & { name: string } =>
          row.name !== null && !containsModelCredential(row.name));
        if (visible.length) {
          const owners = await modelOwners(tx, source, [...new Set(visible.map(row => row.ownerId))]);
          for (const { ownerId, name } of visible) {
            const owner = owners.get(ownerId);
            if (!owner || !isAccountTokenModelAllowed(owner.modelAllowlist, name)) continue;
            let group = groups.get(name);
            if (!group) {
              group = { accounts: new Set(), sites: new Set(), tokens: 0 };
              groups.set(name, group);
            }
            group.accounts.add(owner.accountId);
            group.sites.add(owner.siteId);
            // 数据库对 (token_id, model_name) 有唯一约束。
            if (source === 'token') group.tokens++;
          }
        }
        if (page.length < MODEL_PAGE_SIZE) break;
        cursor = page[page.length - 1].id;
        if (runtimeDbDialect === 'sqlite') await setImmediate();
      }
    }
  });
  signal?.throwIfAborted();
  const best: ModelMatch[] = [];
  for (const [name, group] of groups) {
    best.push({ name, accountCount: group.accounts.size, tokenCount: group.tokens, siteCount: group.sites.size });
    best.sort((a, b) => b.accountCount - a.accountCount || b.tokenCount - a.tokenCount || a.name.localeCompare(b.name));
    if (best.length > limit) best.pop();
  }
  return best;
}

export async function searchManagementRecords(input: { query?: string; limit?: number }, signal?: AbortSignal) {
  signal?.throwIfAborted();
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
    models: await searchModels(query, limit, signal),
  };
}

export async function queryGlobalSearch(input: GlobalSearchQuery, signal?: AbortSignal) {
  const query = globalSearchQuerySchema.parse(input);
  return withAdminDataErrors(async () => globalSearchResultSchema.parse(await searchManagementRecords(query, signal)));
}
