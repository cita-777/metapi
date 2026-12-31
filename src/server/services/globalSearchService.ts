import { setImmediate } from 'node:timers/promises';
import { globalSearchQuerySchema, globalSearchResultSchema, type GlobalSearchQuery, type GlobalSearchResult } from '../../shared/adminDataContract.js';
import { SearchQueueFullError, containsModelCredential, sanitizeDisplayText, withAdminDataErrors } from './adminDataSupport.js';
import { platformForSearch } from './sitePlatformAliases.js';
import { and, desc, eq, gt, inArray, or, sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import { db, readSnapshotSignal, runtimeDbDialect, schema, withReadSnapshot, type RuntimeDbDialect, type ReadDb } from '../db/index.js';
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

async function searchAccounts(query: string, limit: number, signal: AbortSignal) {
  const named = await selectAccounts(
    buildContainsIgnoreCaseCondition(buildExtraConfigStringField('displayName'), query),
    limit,
  );
  if (named.length >= limit) {
    return named.slice(0, limit).map(projectAccount);
  }

  signal.throwIfAborted();
  const matched = await selectAccounts(or(
    buildContainsIgnoreCaseCondition(schema.accounts.username, query),
    buildContainsIgnoreCaseCondition(schema.sites.name, query),
    matchSitePlatform(query),
  ), limit);

  signal.throwIfAborted();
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
async function modelPage(tx: ReadDb, source: Source, query: string, cursor?: number): Promise<Candidate[]> {
  const table = source === 'token' ? schema.tokenModelAvailability : schema.modelAvailability;
  const ownerId = source === 'token' ? schema.tokenModelAvailability.tokenId : schema.modelAvailability.accountId;
  const after = cursor === undefined ? undefined : gt(table.id, cursor);
  const match = and(eq(table.available, true), buildContainsIgnoreCaseCondition(table.modelName, query));
  // SQLite 是同步驱动。即便关键词完全没有命中，每次也最多扫描一批就让出事件循环。
  const sqlite = runtimeDbDialect === 'sqlite';
  const name = sqlite ? sql<string | null>`case when ${match} then ${table.modelName} end` : table.modelName;
  const page = tx.select({ id: table.id, ownerId, name }).from(table)
    .where(sqlite ? after : and(after, match)).orderBy(table.id).limit(MODEL_PAGE_SIZE);
  if (!sqlite) return page.all();
  // SQLite 连未命中的行也要读游标，直接取这三列，减少逐行映射占用快照的时间。
  const rows = await page.values() as Array<[number, number, string | null]>;
  return rows.map(([id, ownerId, name]) => ({ id, ownerId, name }));
}

type Owner = { accountId: number; siteId: number; modelAllowlist: string | null };

async function modelOwners(tx: ReadDb, source: Source, ids: number[]): Promise<Map<number, Owner>> {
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

// 账号和站点分别去重。只有一两个来源时直接保存编号，更多来源用 Set 避免反复线性查找。
type SourceIds = number | [number, number] | Set<number>;

function addSourceId(ids: SourceIds, id: number): SourceIds {
  if (typeof ids === 'number') return ids === id ? ids : [ids, id];
  if (ids instanceof Set) return ids.add(id);
  if (ids.includes(id)) return ids;
  return new Set<number>().add(ids[0]).add(ids[1]).add(id);
}

function sourceCount(ids: SourceIds) {
  if (typeof ids === 'number') return 1;
  return ids instanceof Set ? ids.size : ids.length;
}

function compareModels(a: ModelMatch, b: ModelMatch) {
  return b.accountCount - a.accountCount || b.tokenCount - a.tokenCount || a.name.localeCompare(b.name);
}

async function searchModels(query: string, limit: number, signal: AbortSignal): Promise<ModelMatch[]> {
  signal.throwIfAborted();
  const groups = await withReadSnapshot(async tx => {
    // 每次快照独立按原名分组。只保留去重所需的编号，不累积原始行、凭据或令牌策略。
    const groups = new Map<string, { accounts: SourceIds; sites: SourceIds; tokens: number }>();
    for (const source of ['token', 'direct'] as const) {
      let cursor: number | undefined;
      for (;;) {
        signal.throwIfAborted();
        const page = await modelPage(tx, source, query, cursor);
        signal.throwIfAborted();
        const visible = page.filter((row): row is Candidate & { name: string } =>
          row.name !== null && !containsModelCredential(row.name));
        if (visible.length) {
          const owners = await modelOwners(tx, source, [...new Set(visible.map(row => row.ownerId))]);
          signal.throwIfAborted();
          for (const { ownerId, name } of visible) {
            const owner = owners.get(ownerId);
            if (!owner || !isAccountTokenModelAllowed(owner.modelAllowlist, name)) continue;
            let group = groups.get(name);
            if (!group) {
              group = { accounts: owner.accountId, sites: owner.siteId, tokens: 0 };
              groups.set(name, group);
            } else {
              group.accounts = addSourceId(group.accounts, owner.accountId);
              group.sites = addSourceId(group.sites, owner.siteId);
            }
            // 数据库对 (token_id, model_name) 有唯一约束。
            if (source === 'token') group.tokens++;
          }
        }
        if (page.length < MODEL_PAGE_SIZE) break;
        cursor = page[page.length - 1].id;
        if (runtimeDbDialect === 'sqlite') await setImmediate();
      }
    }
    return groups;
  });
  signal.throwIfAborted();
  const best: ModelMatch[] = [];
  for (const [name, group] of groups) {
    const match = {
      name, accountCount: sourceCount(group.accounts), tokenCount: group.tokens, siteCount: sourceCount(group.sites),
    };
    if (best.length === limit && compareModels(match, best[limit - 1]) >= 0) continue;
    best.push(match);
    best.sort(compareModels);
    if (best.length > limit) best.pop();
  }
  return best;
}

// 在第一条查询前排队，避免等待者先堵在连接池或 SQLite 事务后面。每个进程只有一条
// 搜索持有长快照，等驱动完成提交、回滚或关闭只读连接后才交给下一条。
const MAX_WAITING_SEARCHES = 16;
const waitingSearches = new Set<() => void>();
let searching = false;

async function withSearchSlot<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  const queued = searching;
  if (queued) {
    if (waitingSearches.size >= MAX_WAITING_SEARCHES) throw new SearchQueueFullError();
    await new Promise<void>((resolve, reject) => {
      const start = () => {
        waitingSearches.delete(start);
        signal.removeEventListener('abort', cancel);
        resolve();
      };
      const cancel = () => {
        waitingSearches.delete(start);
        reject(signal.reason);
      };
      waitingSearches.add(start);
      signal.addEventListener('abort', cancel, { once: true });
    });
  }
  searching = true;
  try {
    // 两个 SQLite 读快照之间留一轮给写入方，否则连续搜索时 WAL 一直没有重用窗口。
    if (queued && runtimeDbDialect === 'sqlite') await setImmediate();
    signal.throwIfAborted();
    return await run();
  } finally {
    const next = waitingSearches.values().next().value;
    if (next) next();
    else searching = false;
  }
}

async function searchManagementRecords(input: { query?: string; limit?: number }, requestSignal?: AbortSignal) {
  requestSignal?.throwIfAborted();
  const query = typeof input.query === 'string' ? input.query.trim() : '';
  if (!query) {
    return { accounts: [], accountTokens: [], sites: [], checkinLogs: [], proxyLogs: [], models: [] };
  }
  const rawLimit = typeof input.limit === 'number' && Number.isFinite(input.limit) && input.limit > 0
    ? input.limit
    : 20;
  const limit = Math.min(Math.ceil(rawLimit / 6), 10);
  const signal = readSnapshotSignal(requestSignal);
  return withSearchSlot(signal, async () => {
    const accounts = await searchAccounts(query, limit, signal);
    signal.throwIfAborted();
    const accountTokens = await searchAccountTokens(query, limit);
    signal.throwIfAborted();
    const sites = await searchSites(query, limit);
    signal.throwIfAborted();
    const checkinLogs = await searchCheckinLogs(query, limit);
    signal.throwIfAborted();
    const proxyLogs = await searchProxyLogs(query, limit);
    return {
      accounts,
      accountTokens,
      sites: sites.map(row => ({
        ...row, name: sanitizeDisplayText(row.name), url: sanitizeDisplayText(row.url),
      })),
      checkinLogs,
      proxyLogs: proxyLogs.map(row => ({ ...row, modelRequested: sanitizeDisplayText(row.modelRequested) })),
      models: await searchModels(query, limit, signal),
    };
  });
}

export async function queryGlobalSearch(input: GlobalSearchQuery, signal?: AbortSignal) {
  const query = globalSearchQuerySchema.parse(input);
  return withAdminDataErrors(async () => globalSearchResultSchema.parse(await searchManagementRecords(query, signal)));
}
