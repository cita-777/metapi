import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { isAccountTokenCurrentIdentity } from './accountTokenModelPolicy.js';
import { hasOauthProvider } from './accountExtraConfig.js';
import { and, eq, isNull, ne, or } from 'drizzle-orm';
import { AccountUpdateConflictError, lockAccountIdentity, withAccountIdentityTransaction as withTokenOwnerTransaction } from './accountIdentityTransaction.js';
import { withUnchangedSite, type SiteSnapshot } from './siteWriteScope.js';
import { db, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import type { ApiTokenInfo } from './platforms/base.js';
import type { PanelTokenEvidence } from './panelTokenCreation.js';
import { getInsertedRowId, insertAndGetById } from '../db/insertHelpers.js';

export type UpstreamApiToken = Pick<ApiTokenInfo, 'unavailableReason' | 'availabilityInferred'> & {
  name?: string | null;
  key?: string | null;
  enabled?: boolean | null;
  tokenGroup?: string | null;
};

/**
 * 通过创建回执核对新令牌，在同一事务中应用用户选择。
 * 用户选择停用时，读到完整 Key 后也不启用。无法核对受限创建时，暂缓导入无法排除的新项。
 */
export type NewAccountTokenOptions = {
  evidence: PanelTokenEvidence;
  name: string;
  group?: string;
  modelAllowlist?: string | null;
  enabled?: boolean;
  isDefault?: boolean;
};

type AccountTokenRow = typeof schema.accountTokens.$inferSelect;

export { isMaskedTokenValue };

export const ACCOUNT_TOKEN_VALUE_STATUS_READY = 'ready' as const;
export const ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING = 'masked_pending' as const;
/** 创建时选择停用或首次读取即停用的令牌。之后读到完整 Key 也保持停用。 */
export const ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED = 'created_disabled' as const;
/** 面板只确认创建，尚无可核对的凭据。由用户补全，普通同步不能替它挑选 Key。 */
export const ACCOUNT_TOKEN_SOURCE_CREATION_PENDING = 'creation_pending' as const;
/** 仅同步能记录：该身份的完整令牌原本启用，因过期或额度耗尽暂时停用。 */
const ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE = 'sync_unavailable' as const;

export type AccountTokenValueStatus =
  | typeof ACCOUNT_TOKEN_VALUE_STATUS_READY
  | typeof ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING;

/** 客户端或备份提供的来源不能赋予恢复资格。只改元数据时保留已有暂停状态。 */
export function externalAccountTokenSource(source: string | null | undefined, previous?: string | null) {
  if (previous === ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE) return previous;
  return source === ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE ? 'sync' : source;
}

// 省略分组或完全打码的上游项不能直接排除。暂停和恢复都要求唯一匹配。
function matchesMaskedUpstream(local: AccountTokenRow, upstream: UpstreamApiToken, name: string) {
  return local.name === name && (!hasVisibleTokenPart(upstream.key) || matchesMaskedTokenValue(local.token, upstream.key))
    && (!upstream.tokenGroup?.trim() || (isMaskedPendingAccountToken(local) && !local.tokenGroup?.trim())
      || sameTokenGroup(local.tokenGroup, local.name, upstream.tokenGroup, name));
}

function syncedReadyTokenState(local: AccountTokenRow, upstream: UpstreamApiToken) {
  const paused = local.source === ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE && local.enabled === false;
  if (!paused && !(upstream.unavailableReason && local.enabled === true)) {
    return { enabled: local.enabled === true, source: 'sync' };
  }
  const unavailable = { enabled: false, source: ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE };
  if (upstream.unavailableReason || upstream.enabled !== true || upstream.availabilityInferred) return unavailable;
  return { enabled: true, source: 'sync' };
}

export function normalizeTokenForDisplay(token?: string | null): string {
  const value = token?.trim();
  if (!value) return '';
  if (!value.toLowerCase().startsWith('sk-')) {
    return `sk-${value}`;
  }
  return value;
}

export function maskToken(token?: string | null): string {
  const value = normalizeTokenForDisplay(token);
  if (!value) return '';
  if (value.length <= 7) return 'sk-***';
  const visibleMiddle = value.slice(3, 6);
  if (value.length <= 12) return `sk-${visibleMiddle}***${value.slice(-2)}`;
  return `sk-${visibleMiddle}***${value.slice(-4)}`;
}

function normalizeTokenName(name: string | null | undefined, fallbackIndex = 1): string {
  const trimmed = (name || '').trim();
  if (trimmed) return trimmed;
  return fallbackIndex === 1 ? 'default' : `token-${fallbackIndex}`;
}

function normalizeTokenValue(token: string | null | undefined): string | null {
  const trimmed = (token || '').trim();
  return trimmed.length > 0 ? trimmed : null;
}

// 先用完整 Key 确认身份并更新名称、分组。否则排在前面的掩码可能按旧名称误停另一条令牌。
function partitionUpstreamTokens(tokens: UpstreamApiToken[]) {
  type Entry = { upstream: UpstreamApiToken; tokenValue: string };
  const complete: Entry[] = [];
  const masked: Entry[] = [];
  for (const upstream of tokens) {
    const tokenValue = normalizeTokenValue(upstream.key);
    if (!tokenValue) continue;
    const group = isMaskedTokenValue(tokenValue) ? masked : complete;
    group.push({ upstream, tokenValue });
  }
  return { complete, masked };
}

function normalizeMaskedTokenForCompare(token: string | null | undefined): string {
  return normalizeTokenForDisplay(token).replace(/•/g, '*');
}

function hasVisibleTokenPart(token: string | null | undefined) {
  return /[^*]/.test(normalizeMaskedTokenForCompare(token).replace(/^sk-/i, ''));
}

function matchesMaskedTokenValue(
  token: string | null | undefined,
  maskedToken: string | null | undefined,
): boolean {
  const value = normalizeMaskedTokenForCompare(token);
  const normalizedMasked = normalizeMaskedTokenForCompare(maskedToken);
  if (!value || !normalizedMasked) return false;

  const firstMaskIndex = normalizedMasked.indexOf('*');
  if (firstMaskIndex < 0) return value === normalizedMasked;
  const lastMaskIndex = normalizedMasked.lastIndexOf('*');

  const prefix = normalizedMasked.slice(0, firstMaskIndex);
  const suffix = normalizedMasked.slice(lastMaskIndex + 1);
  const visiblePrefix = prefix.replace(/^sk-/i, '');
  if (!visiblePrefix && !suffix) return false;
  // 两边都打码时，星号个数不代表被隐藏的长度。只有可见部分冲突才能排除待补全项。
  if (value.includes('*')) {
    const localPrefix = value.slice(0, value.indexOf('*'));
    const localSuffix = value.slice(value.lastIndexOf('*') + 1);
    return (prefix.startsWith(localPrefix) || localPrefix.startsWith(prefix))
      && (suffix.endsWith(localSuffix) || localSuffix.endsWith(suffix));
  }
  return value.length >= prefix.length + suffix.length && value.startsWith(prefix) && value.endsWith(suffix);
}

// 单 Key 查询没有名称和分组，不能靠自动生成的名称认领占位，或把同一个 Key 当成无限制的新令牌。
// 完全打码时无法排除任何候选。等带名称和分组的列表同步后再补全。
function mayAlreadyHaveToken(rows: AccountTokenRow[], key: string): boolean {
  const full = normalizeTokenForDisplay(key);
  return rows.some((row) => {
    if (isReadyAccountToken(row)) return normalizeTokenForDisplay(row.token) === full;
    return row.source === ACCOUNT_TOKEN_SOURCE_CREATION_PENDING
      || !hasVisibleTokenPart(row.token) || matchesMaskedTokenValue(full, row.token);
  });
}

type PendingTokenMatch = AccountTokenRow | 'ambiguous' | null;

/**
 * 为站点返回的令牌找出对应的待补全令牌。同名同分组可能有多个令牌，先看打码值的可见部分；
 * 对不上时才只凭名称和分组，并让开明显属于其他令牌的行。
 * 认不准、又可能用错停用选择或模型范围时返回 `ambiguous`。
 */
function createPendingTokenMatcher(existing: AccountTokenRow[], upstreamTokens: UpstreamApiToken[]) {
  // 同步过程中会改写这些行，匹配始终按同步前的内容判断。
  const pending = existing.filter((row) => isMaskedPendingAccountToken(row)
    && row.source !== ACCOUNT_TOKEN_SOURCE_CREATION_PENDING).map((row) => ({
    row,
    before: { ...row },
    policy: JSON.stringify([row.source === ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED, row.modelAllowlist]),
  }));
  const readyValues = new Set(existing.filter(isReadyAccountToken).map((row) => normalizeTokenForDisplay(row.token)));
  const claimed = new Set<number>();
  const visiblyMatches = (value: string, maskedToken: string) => (isMaskedTokenValue(value)
    ? hasVisibleTokenPart(value)
      && normalizeMaskedTokenForCompare(value) === normalizeMaskedTokenForCompare(maskedToken)
    : matchesMaskedTokenValue(value, maskedToken));
  const unrestricted = JSON.stringify([false, null]);

  const candidatesFor = (value: string, name: string, group: string | null, others: string[]) => {
    const labelled = pending.filter(({ row, before }) => existing.includes(row)
      && before.name === name && sameTokenGroup(before.tokenGroup, before.name, group, name));
    const visible = labelled.filter(({ before }) => visiblyMatches(value, before.token));
    return visible.length > 0
      ? visible
      : labelled.filter(({ before }) => !others.some((other) => visiblyMatches(other, before.token)));
  };

  return (value: string, name: string, group: string | null): PendingTokenMatch => {
    const peers = [...new Set(upstreamTokens.flatMap((token) => {
      const key = normalizeTokenForDisplay(token.key);
      return key && !readyValues.has(key) && token.name?.trim() === name
        && sameTokenGroup(token.tokenGroup, name, group, name) ? [key] : [];
    }))];
    const candidates = candidatesFor(value, name, group, peers.filter((key) => key !== value));
    if (candidates.length === 0) return null;
    if (!isMaskedTokenValue(value)) {
      const policies = new Set(candidates.map((candidate) => candidate.policy));
      const claimants = peers.filter((key) => candidatesFor(key, name, group, peers.filter((other) => other !== key))
        .some((candidate) => candidates.includes(candidate)));
      if (policies.size > 1 || (!policies.has(unrestricted) && claimants.length > candidates.length)) return 'ambiguous';
    }
    const match = candidates.find(({ row }) => !claimed.has(row.id))?.row ?? null;
    if (match) claimed.add(match.id);
    return match;
  };
}

function normalizeTokenValueStatus(value: string | null | undefined): AccountTokenValueStatus {
  const normalized = (value || '').trim().toLowerCase();
  return normalized === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
    ? ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
    : ACCOUNT_TOKEN_VALUE_STATUS_READY;
}

export function resolveAccountTokenValueStatus(
  value: Pick<AccountTokenRow, 'token' | 'valueStatus'> | string | null | undefined,
): AccountTokenValueStatus {
  if (typeof value === 'string' || value == null) {
    return normalizeTokenValueStatus(value);
  }

  const explicit = normalizeTokenValueStatus(value.valueStatus);
  if (explicit === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
    return ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING;
  }
  return isMaskedTokenValue(value.token)
    ? ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
    : ACCOUNT_TOKEN_VALUE_STATUS_READY;
}

export function isReadyAccountToken(token: Pick<AccountTokenRow, 'token' | 'valueStatus'> | null | undefined): boolean {
  if (!token) return false;
  return resolveAccountTokenValueStatus(token) === ACCOUNT_TOKEN_VALUE_STATUS_READY
    && !isMaskedTokenValue(token.token);
}

export function isMaskedPendingAccountToken(token: Pick<AccountTokenRow, 'token' | 'valueStatus'> | null | undefined): boolean {
  if (!token) return false;
  return resolveAccountTokenValueStatus(token) === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING;
}

export function isUsableAccountToken(token: AccountTokenRow | null | undefined): boolean {
  if (!token) return false;
  return token.identityStatus !== 'quarantined' && token.enabled === true && isReadyAccountToken(token);
}

/** 只认同账号同值的唯一默认项。没有或有多个默认项时保留首条匹配，不能跳过停用或受限的令牌。 */
export function indexAccountFallbackTokens(
  tokens: readonly AccountTokenRow[],
  apiTokenFor: (accountId: number) => string | null | undefined,
) {
  const matches = new Map<number, AccountTokenRow>();
  const defaults = new Map<number, AccountTokenRow | null>();
  for (const token of tokens) {
    const { accountId } = token;
    if (token.token !== apiTokenFor(accountId)) continue;
    if (!matches.has(accountId)) matches.set(accountId, token);
    if (token.isDefault === true) defaults.set(accountId, defaults.has(accountId) ? null : token);
  }
  for (const [accountId, token] of defaults) {
    if (token) matches.set(accountId, token);
  }
  return matches;
}

/** 未绑定的 OAuth 通道使用独立访问令牌时，不继承账号默认 Key 的模型限制和身份。 */
export function getAccountFallbackToken(
  account: typeof schema.accounts.$inferSelect,
  fallbackByAccountId: ReadonlyMap<number, AccountTokenRow>,
) {
  const token = fallbackByAccountId.get(account.id);
  if (!token) return null;
  const accessToken = account.accessToken.trim();
  if (accessToken && accessToken !== token.token.trim() && hasOauthProvider(account)) return null;
  return token;
}

function normalizeTokenGroup(value: string | null | undefined, tokenName?: string | null): string | null {
  const explicit = (value || '').trim();
  if (explicit.length > 0) return explicit;

  const name = (tokenName || '').trim();
  if (!name) return null;
  const normalized = name.toLowerCase();
  if (normalized === 'default' || normalized === '默认' || /^default($|[-_\s])/.test(normalized)) {
    return 'default';
  }
  if (/^token-\d+$/.test(normalized)) return null;
  return name;
}

function sameTokenGroup(
  leftGroup: string | null | undefined,
  leftName: string | null | undefined,
  rightGroup: string | null | undefined,
  rightName: string | null | undefined,
): boolean {
  return normalizeTokenGroup(leftGroup, leftName) === normalizeTokenGroup(rightGroup, rightName);
}

function hasChanges<T>(row: T, values: Partial<T>) {
  for (const field in values) {
    if (row[field] !== values[field]) return true;
  }
  return false;
}

async function updateTokenIfChanged(
  database: typeof db, row: AccountTokenRow, now: string,
  values: Partial<Pick<AccountTokenRow, 'name' | 'token' | 'tokenGroup' | 'valueStatus' | 'source' | 'enabled' | 'isDefault'>>,
) {
  if (!hasChanges(row, values)) return;
  const changes = { ...values, updatedAt: now };
  await database.update(schema.accountTokens).set(changes).where(eq(schema.accountTokens.id, row.id)).run();
  Object.assign(row, changes);
}

async function updateAccountApiToken(database: typeof db, accountId: number, tokenValue: string | null, current?: string | null) {
  // 凭据区分大小写，不能依赖外部库的默认排序规则。
  if (current === undefined) {
    const owner = await database.select({ apiToken: schema.accounts.apiToken })
      .from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
    current = owner?.apiToken;
  }
  const apiToken = tokenValue || null;
  if (apiToken === current) return;
  await database.update(schema.accounts)
    .set({ apiToken, updatedAt: new Date().toISOString() })
    .where(eq(schema.accounts.id, accountId))
    .run();
}

async function updateDefaultFlags(database: typeof db, accountId: number, selected: AccountTokenRow | null) {
  const now = new Date().toISOString();
  // 旧身份、隔离项和空标记也要清理，不能只检查本次同步的可用令牌。
  await database.update(schema.accountTokens)
    .set({ isDefault: false, updatedAt: now })
    .where(and(
      eq(schema.accountTokens.accountId, accountId),
      selected ? ne(schema.accountTokens.id, selected.id) : undefined,
      or(eq(schema.accountTokens.isDefault, true), isNull(schema.accountTokens.isDefault)),
    )).run();
  if (selected && !selected.isDefault) {
    await database.update(schema.accountTokens).set({ isDefault: true, updatedAt: now })
      .where(eq(schema.accountTokens.id, selected.id)).run();
  }
}

export async function getPreferredAccountToken(accountId: number, database = db) {
  const owner = await database.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!owner) return null;
  const tokens = await database.select()
    .from(schema.accountTokens)
    .where(and(eq(schema.accountTokens.accountId, accountId), eq(schema.accountTokens.enabled, true)))
    .all();

  const usableTokens = tokens.filter((token) => isUsableAccountToken(token) && isAccountTokenCurrentIdentity(token, owner));
  if (usableTokens.length === 0) return null;

  const preferred = usableTokens.find((t) => t.isDefault) || usableTokens[0];
  return preferred;
}

async function ensureDefaultTokenForAccountInTransaction(
  accountId: number,
  tokenValue: string,
  options: { name?: string; source?: string; enabled?: boolean; tokenGroup?: string | null; chosenByUser?: boolean; rejectDisabled?: boolean } | undefined,
  database: typeof db,
  owner: Pick<typeof schema.accounts.$inferSelect, 'id' | 'identityRevision'>,
): Promise<number | null> {
  const normalizedToken = normalizeTokenValue(tokenValue);
  if (!normalizedToken) return null;
  if (isMaskedTokenValue(normalizedToken)) return null;
  const tokenGroup = normalizeTokenGroup(options?.tokenGroup, options?.name) || 'default';

  const now = new Date().toISOString();
  const tokens = await database.select()
    .from(schema.accountTokens)
    .where(eq(schema.accountTokens.accountId, accountId))
    .all();

  const currentTokens: AccountTokenRow[] = tokens.filter((token: AccountTokenRow) => isAccountTokenCurrentIdentity(token, owner));
  // 旧账号字段可能是排队前的快照。恢复旧数据时优先采用锁内读到的手动默认选择。
  if (options?.source === 'legacy' && !options.chosenByUser) {
    const selected = currentTokens.find((token) => token.isDefault && isUsableAccountToken(token));
    if (selected) {
      await updateAccountApiToken(database, accountId, selected.token);
      return selected.id;
    }
  }
  let target = currentTokens.find((t) => t.token === normalizedToken) || null;
  if (options?.rejectDisabled && target && !target.enabled) {
    throw new AccountUpdateConflictError('该模型 Key 已停用，请先在令牌管理中启用');
  }
  // 自动发现不能覆盖停用记录，也不能仅凭一个值认领占位。用户明确填写的完整 Key 仍按原流程处理。
  const keepDisabled = target && !target.enabled && options?.enabled === undefined && options?.tokenGroup === undefined;
  if (!options?.chosenByUser && (keepDisabled || (!target && mayAlreadyHaveToken(currentTokens, normalizedToken)))) {
    return (await repairDefaultTokenForDatabase(accountId, database))?.id ?? null;
  }
  const enabled = options?.enabled ?? (target ? target.enabled : true);
  if (!target) {
    const inserted = await database.insert(schema.accountTokens)
      .values({
        accountId,
        accountIdentityRevision: owner.identityRevision,
        name: normalizeTokenName(options?.name, tokens.length + 1),
        token: normalizedToken,
        tokenGroup,
        valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
        source: externalAccountTokenSource(options?.source) || 'manual',
        enabled,
        isDefault: enabled === true,
        createdAt: now,
        updatedAt: now,
      })
      .run();
    const insertedId = getInsertedRowId(inserted);
    target = insertedId != null
      ? (await database.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, insertedId)).get()) ?? null
      : null;
    if (!target) return null;
  } else {
    await updateTokenIfChanged(database, target, now, {
      // 默认名称只用于新令牌；已有令牌的名称和分组由同步或显式编辑维护。
      tokenGroup: options?.tokenGroup === undefined ? target.tokenGroup : tokenGroup,
      valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
      source: target.source === ACCOUNT_TOKEN_SOURCE_UPSTREAM_UNAVAILABLE && options?.enabled === undefined
        ? target.source
        : externalAccountTokenSource(options?.source || target.source) || 'manual',
      enabled,
      isDefault: enabled === true,
    });
  }

  if (!enabled) {
    const preferred = await repairDefaultTokenForDatabase(accountId, database);
    return preferred?.id ?? null;
  }

  await setDefaultInTransaction(database, target);
  return target.id;
}

// 已验证的手填模型 Key 与所属连接共用事务，不能留下只有账号字段、没有令牌记录的状态。
export async function savePastedModelKey(
  tx: typeof db, owner: Pick<typeof schema.accounts.$inferSelect, 'id' | 'identityRevision'>, token: string,
) {
  const id = await ensureDefaultTokenForAccountInTransaction(
    owner.id, token, { source: 'manual', chosenByUser: true, rejectDisabled: true }, tx, owner,
  );
  if (id == null) throw new Error('创建令牌失败');
}

/** 调用方持有连接身份锁，且已复核令牌归属、代次和可用性。 */
export async function setDefaultInTransaction(database: typeof db, token: AccountTokenRow, currentKey?: string | null) {
  await updateDefaultFlags(database, token.accountId, token);
  await updateAccountApiToken(database, token.accountId, token.token, currentKey);
}

type TokenOwner = Pick<typeof schema.accounts.$inferSelect, 'id' | 'identityRevision'>;

/** 需要远端验证时，先复核站点，再锁验证前的连接代次，最后写令牌及默认项。 */
function writeManualToken<T>(owner: TokenOwner, site: SiteSnapshot | undefined, save: (tx?: typeof db) => Promise<T>) {
  if (!site) return save();
  return withUnchangedSite(site, async (tx) => {
    const current = await lockAccountIdentity(tx, owner.id, owner.identityRevision);
    if (current.siteId !== site.id) throw new AccountUpdateConflictError('连接身份已变更，请重新读取并验证');
    return save(tx);
  });
}

type ManualTokenInput = {
  token: string; name?: string; group?: string; source?: string; modelAllowlist: string | null;
  enabled?: boolean; isDefault?: boolean; verifiedSite?: SiteSnapshot;
};

export function insertManualAccountToken(owner: TokenOwner, input: ManualTokenInput) {
  return writeManualToken(owner, input.verifiedSite, (tx) => insertManualAccountTokenForDatabase(owner, input, tx));
}

export async function insertManualAccountTokenForDatabase(owner: TokenOwner, input: ManualTokenInput, tx?: typeof db) {
  const now = new Date().toISOString();
  const existing: AccountTokenRow[] = await (tx ?? db).select().from(schema.accountTokens)
    .where(eq(schema.accountTokens.accountId, owner.id)).all();
  const masked = isMaskedTokenValue(input.token);
  const enabled = !masked && (input.enabled ?? true);
  const created = await insertAndGetById({
    txDb: tx, table: schema.accountTokens,
    values: {
      accountId: owner.id, accountIdentityRevision: owner.identityRevision,
      name: normalizeTokenName(input.name, existing.length + 1), token: input.token,
      tokenGroup: input.group?.trim() || null, modelAllowlist: input.modelAllowlist,
      valueStatus: masked ? ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING : ACCOUNT_TOKEN_VALUE_STATUS_READY,
      source: masked && input.enabled === false
        ? ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED : externalAccountTokenSource(input.source) || 'manual',
      enabled, isDefault: false, createdAt: now, updatedAt: now,
    },
    insertErrorMessage: '创建令牌失败',
  });
  if (enabled && (input.isDefault || existing.every((token) => !token.isDefault))) {
    if (tx) await setDefaultInTransaction(tx, created);
    else await setDefaultToken(created.id);
  }
  return { id: created.id, revision: created.revision };
}

export function tokenVersionWhere(token: AccountTokenRow) {
  return and(
    eq(schema.accountTokens.id, token.id),
    eq(schema.accountTokens.accountId, token.accountId),
    eq(schema.accountTokens.revision, token.revision),
  );
}

export const staleTokenMessage = '令牌已被另一操作变更，请重新读取';

export function updateManualAccountToken(
  owner: TokenOwner, existing: AccountTokenRow, updates: Partial<typeof schema.accountTokens.$inferInsert>,
  isDefault?: boolean, verifiedSite?: SiteSnapshot,
) {
  return writeManualToken(owner, verifiedSite, async (tx) => {
    const database = tx ?? db;
    const updated = await database.update(schema.accountTokens).set(updates).where(tokenVersionWhere(existing)).run();
    if (updated.changes !== 1) throw new AccountUpdateConflictError(staleTokenMessage);
    const read = () => database.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, existing.id)).get();
    const latest = await read();
    if (!latest) return undefined;
    if ((isDefault || latest.isDefault) && isUsableAccountToken(latest)) {
      if (!tx) await setDefaultToken(existing.id);
      else if (isAccountTokenCurrentIdentity(latest, owner)) await setDefaultInTransaction(tx, latest);
    } else if (existing.isDefault && (!isUsableAccountToken(latest) || isDefault === false)) {
      if (tx) await repairDefaultTokenForDatabase(existing.accountId, tx);
      else await repairDefaultToken(existing.accountId);
    }
    return read();
  });
}

export async function setDefaultToken(tokenId: number): Promise<boolean> {
  const target = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
  if (!target) return false;
  return withTokenOwnerTransaction(target.accountId, target.accountIdentityRevision, async (database, owner) => {
    const current = await database.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
    if (!current || !isUsableAccountToken(current) || !isAccountTokenCurrentIdentity(current, owner)) return false;
    await setDefaultInTransaction(database, current, owner.apiToken);
    return true;
  });
}

export async function repairDefaultTokenForDatabase(accountId: number, database: typeof db): Promise<AccountTokenRow | null> {
  const tokens = await database.select()
    .from(schema.accountTokens)
    .where(eq(schema.accountTokens.accountId, accountId))
    .all();

  const owner = await database.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!owner) return null;
  const enabled = tokens.filter((token) => isUsableAccountToken(token) && isAccountTokenCurrentIdentity(token, owner));
  const selected = enabled.find((token) => token.isDefault) ?? enabled[0] ?? null;
  if (tokens.some((token: AccountTokenRow) => token.isDefault !== (token.id === selected?.id))) {
    await updateDefaultFlags(database, accountId, selected);
  }
  await updateAccountApiToken(database, accountId, selected?.token ?? null, owner.apiToken);
  return selected;
}

export function hasPanelTokenRestrictions(requested?: NewAccountTokenOptions) {
  return !!requested && (requested.enabled === false || !!requested.modelAllowlist);
}

export function hasPanelTokenPolicy(requested: { enabled?: boolean; isDefault?: boolean; modelAllowlist?: unknown }) {
  return requested.enabled !== undefined || requested.isDefault !== undefined || requested.modelAllowlist !== undefined;
}

function identifyCreatedTokens(
  tokens: UpstreamApiToken[], requested: NewAccountTokenOptions, existing: AccountTokenRow[], accountKey: string | null,
) {
  const { evidence: { returnedKey, previousTokens = [] }, name, group } = requested;
  if (!returnedKey) return { tokens };
  const key = normalizeTokenForDisplay(returnedKey);
  // 创建前已见过的完整值不能认作新项，也不能用请求中的名称和策略覆盖本地记录。
  const known = [accountKey, ...previousTokens.map((token) => token.key), ...existing.map((row) => row.token)];
  if (known.some((value) => normalizeTokenForDisplay(value) === key)) return { tokens };
  const exact = tokens.filter((token) => normalizeTokenForDisplay(token.key) === key);
  if (exact.length === 1) return { tokens, candidate: exact[0] };

  // 同一份清单可用分组区分同名项。旧项可能已经改名或换组，只能按凭据排除。
  const masks = tokens.filter((token) => token.name?.trim() === name
    && (!group || !token.tokenGroup?.trim() || token.tokenGroup.trim() === group)
    && isMaskedTokenValue(token.key) && (!hasVisibleTokenPart(token.key) || matchesMaskedTokenValue(key, token.key)));
  if (!exact.length && !masks.length && !hasPanelTokenRestrictions(requested)) return { tokens };
  const [mask] = masks;
  const unique = !exact.length && masks.length === 1 && hasVisibleTokenPart(mask.key) && (!group || !!mask.tokenGroup?.trim())
    && !tokens.some((token) => token !== mask && token.name?.trim() === name
      && (!mask.tokenGroup?.trim() || !token.tokenGroup?.trim() || token.tokenGroup.trim() === mask.tokenGroup.trim())
      && matchesMaskedTokenValue(token.key, mask.key))
    && !known.some((value) => matchesMaskedTokenValue(value, mask.key));
  // 清单缺失或有歧义时，只按回执保存完整值和用户限制，保持停用。
  const candidate: UpstreamApiToken = unique
    ? { ...mask, key: returnedKey }
    : { name, tokenGroup: group, key: returnedKey, enabled: false };
  return {
    tokens: [...tokens.filter((token) => !masks.includes(token) && !exact.includes(token)), candidate],
    candidate, unconfirmed: !unique,
  };
}

// 连接身份锁内读取。刷新模型只核对令牌归属和版本，不应改写令牌的更新时间。
export async function lockActiveAccountTokens(
  database: typeof db, owner: TokenOwner, token?: Pick<AccountTokenRow, 'id' | 'revision'>,
) {
  const query = database.select()
    .from(schema.accountTokens)
    .where(and(
      eq(schema.accountTokens.accountId, owner.id),
      eq(schema.accountTokens.accountIdentityRevision, owner.identityRevision),
      eq(schema.accountTokens.identityStatus, 'active'),
      token && eq(schema.accountTokens.id, token.id),
      token && eq(schema.accountTokens.revision, token.revision),
    ))
    .orderBy(schema.accountTokens.id);
  // 同步要依据最终的本地开关决定是否恢复。外部库锁定同一批令牌，防止覆盖并发的手动停用。
  const existing: AccountTokenRow[] = await forUpdate(query).all();

  return existing;
}

/** 站点复核和令牌导入共用调用方持有的连接身份锁。 */
export async function syncTokensFromUpstreamInTransaction(
  database: typeof db, owner: typeof schema.accounts.$inferSelect,
  upstreamTokens: UpstreamApiToken[], newTokenOptions?: NewAccountTokenOptions,
) {
  const accountId = owner.id;
  const now = new Date().toISOString();
  const existing = await lockActiveAccountTokens(database, owner);
  const insertedRows: AccountTokenRow[] = [];
  let createdToken: AccountTokenRow | undefined;
  const receiptOnly = newTokenOptions && !upstreamTokens.length;
  const creation = newTokenOptions && identifyCreatedTokens(upstreamTokens, newTokenOptions, existing, owner.apiToken);
  if (creation) upstreamTokens = creation.tokens;
  const waiting = existing.some((row) => isMaskedPendingAccountToken(row) && row.source === ACCOUNT_TOKEN_SOURCE_CREATION_PENDING);
  const unverified = newTokenOptions && !newTokenOptions.evidence.returnedKey && hasPanelTokenPolicy(newTokenOptions)
    ? newTokenOptions : undefined;
  const pendingCreation = unverified && hasPanelTokenRestrictions(unverified);
  const previous = new Set(unverified?.evidence.previousTokens?.map((token) => normalizeTokenForDisplay(token.key)));
  if (owner.apiToken) previous.add(normalizeTokenForDisplay(owner.apiToken));
  const matchPendingToken = createPendingTokenMatcher(existing, upstreamTokens);
  const { complete, masked } = partitionUpstreamTokens(upstreamTokens);
  const exactKeys = new Set(complete.map(({ tokenValue }) => normalizeTokenForDisplay(tokenValue)));
  // 管理端的 updated 统计匹配的已有令牌，内容相同也要计入。
  let updated = 0;
  let deferred = 0;
  let maskedPending = 0;
  const pendingTokenIds: number[] = [];
  let index = existing.length + 1;

  for (const entry of [...complete, ...masked]) {
    const { upstream, tokenValue } = entry;
    const selected = creation?.candidate === upstream ? newTokenOptions : undefined;
    // 面板可能省略 sk-。规范值只用于比较，写入时保留原始 Key。
    const comparisonKey = normalizeTokenForDisplay(tokenValue);
    const explicitGroup = upstream.tokenGroup?.trim();
    // 旧面板未声明名称时适配器可能已填入 default 或 token-N。这类默认值不是所属分组的凭据。
    const name = upstream.name?.trim();
    const genericName = !name || name === 'default' || /^token-\d+$/.test(name);
    if (!selected && upstream.availabilityInferred && genericName && !explicitGroup
      && mayAlreadyHaveToken(existing, tokenValue)) continue;
    const tokenName = normalizeTokenName(upstream.name, index);
    const enabled = !upstream.unavailableReason && (upstream.enabled ?? true);
    const tokenGroup = normalizeTokenGroup(upstream.tokenGroup, tokenName);
    const nextValueStatus = exactKeys.has(comparisonKey)
      ? ACCOUNT_TOKEN_VALUE_STATUS_READY
      : ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING;

    // 掩码也可能指向清单中的完整 Key。两边都明确分组时才能用分组排除它，无法区分时不改其他令牌，也不另建占位。
    if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING && complete.some(({ upstream: other, tokenValue: key }) =>
      normalizeTokenName(other.name, index) === tokenName
      && (!explicitGroup || !other.tokenGroup?.trim() || other.tokenGroup.trim() === explicitGroup)
      && matchesMaskedTokenValue(key, tokenValue))) continue;

    const byToken = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_READY
      ? existing.find((row) => normalizeTokenForDisplay(row.token) === comparisonKey && isReadyAccountToken(row))
      : undefined;
    // 完整 Key 已经认领的记录（包括本次补全和新建的记录），不再参加掩码匹配。
    const maskedMatches = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING && hasVisibleTokenPart(tokenValue)
      ? existing.filter((row) => !exactKeys.has(normalizeTokenForDisplay(row.token)) && matchesMaskedUpstream(row, upstream, tokenName))
      : [];
    const readyMatches = maskedMatches.filter(isReadyAccountToken);
    const readyMaskedMatch = readyMatches.length === 1 ? readyMatches[0] : null;
    const placeholder = maskedMatches.find(isMaskedPendingAccountToken);
    if (placeholder && readyMatches.length > 0) {
      // 待补全项也可能是这次上报的令牌。只有明确同组且无需改变可用性时，才清理没有独立策略的重复占位。
      const redundant = maskedMatches.length === 2 && explicitGroup && placeholder.tokenGroup?.trim() === explicitGroup && readyMaskedMatch?.enabled
        && upstream.enabled === true && !upstream.unavailableReason && !upstream.availabilityInferred
        && placeholder.source === 'sync' && !placeholder.modelAllowlist
        && normalizeMaskedTokenForCompare(placeholder.token) === normalizeMaskedTokenForCompare(tokenValue);
      if (!redundant) continue;
    }
    // 同一本地令牌可能同时匹配带分组和省略分组的记录。先反查，再应用任一记录的状态。
    if (readyMaskedMatch && masked.some((other) => other !== entry
      && matchesMaskedUpstream(readyMaskedMatch, other.upstream, normalizeTokenName(other.upstream.name, index)))) continue;
    const ready = byToken ?? readyMaskedMatch;
    if (ready) {
      await updateTokenIfChanged(database, ready, now, {
        // 名称和分组可以只返回其一。不能用推断的分组覆盖已有选择，也不能把缺失名称改成默认名。
        ...(upstream.name?.trim() ? { name: tokenName } : {}),
        ...(explicitGroup || (!ready.tokenGroup && upstream.name?.trim()) ? { tokenGroup } : {}),
        valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
        ...syncedReadyTokenState(ready, upstream),
      });

      if (placeholder) {
        await database.delete(schema.accountTokens).where(eq(schema.accountTokens.id, placeholder.id)).run();
        existing.splice(existing.indexOf(placeholder), 1);
      }

      updated++;
      continue;
    }

    // 名称和分组都能改。只能照常导入创建前已见过的完整值或保留原掩码占位。
    // 本次前置清单不能替上一次未核实的创建作证。等待用户补全后再恢复自动导入。
    const knownBefore = previous.has(comparisonKey);
    if (!selected && (waiting || (pendingCreation && !knownBefore))) {
      deferred++;
      continue;
    }
    if (unverified && !knownBefore && (genericName || name === unverified.name)
      && (!explicitGroup || !unverified.group || unverified.group === explicitGroup)) continue;

    // 有完整创建回执的新 Key 不能按名称占用旧占位行，否则两者的限制会混用。
    const matchingPlaceholder = selected
      ? null
      : insertedRows.find((row) => isMaskedPendingAccountToken(row)
        && row.token === tokenValue && row.name === tokenName && row.tokenGroup === tokenGroup)
        ?? matchPendingToken(comparisonKey, tokenName, tokenGroup);
    if (matchingPlaceholder === 'ambiguous') {
      // 保留待补全的行，由用户填写完整 Key；不猜，也不把 Key 当成没有限制的新令牌导入。
      console.warn(`[token-sync] 账号 ${accountId} 有同名同分组的待补全令牌，无法确定对应关系，已跳过一个 Key`);
      continue;
    }

    if (matchingPlaceholder) {
      const isReady = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_READY;
      const createdDisabled = matchingPlaceholder.source === ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED || !enabled;
      const nextEnabled = isReady && enabled && !createdDisabled;
      const nextSource = !isReady && createdDisabled ? ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED : 'sync';
      await updateTokenIfChanged(database, matchingPlaceholder, now, {
        name: tokenName,
        token: tokenValue,
        tokenGroup,
        valueStatus: nextValueStatus,
        source: nextSource,
        enabled: nextEnabled,
        isDefault: false,
      });
      updated++;
      if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
        maskedPending++;
        pendingTokenIds.push(matchingPlaceholder.id);
      }
      continue;
    }

    const allow = enabled && selected?.enabled !== false;
    const inserted = await database.insert(schema.accountTokens)
      .values({
        accountId,
        accountIdentityRevision: owner.identityRevision,
        name: tokenName,
        token: tokenValue,
        tokenGroup,
        valueStatus: nextValueStatus,
        source: allow ? 'sync' : ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED,
        enabled: nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_READY && allow,
        modelAllowlist: selected?.modelAllowlist,
        isDefault: false,
        createdAt: now,
        updatedAt: now,
      })
      .run();
    const insertedId = getInsertedRowId(inserted);
    if (insertedId == null) continue;
    const createdRow = await database.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, insertedId)).get();
    if (!createdRow) continue;

    existing.push(createdRow);
    insertedRows.push(createdRow);
    if (selected && !creation?.unconfirmed) createdToken = createdRow;
    index++;
    if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
      maskedPending++;
      pendingTokenIds.push(createdRow.id);
    }
  }

  if (pendingCreation) {
    // 没有凭据的受理回执也要跨同步保留限制。占位只代表这次请求，不作为创建 ID 返回。
    const { id } = await insertManualAccountTokenForDatabase(owner, {
      token: '***', name: unverified.name, group: unverified.group,
      modelAllowlist: unverified.modelAllowlist ?? null, source: ACCOUNT_TOKEN_SOURCE_CREATION_PENDING,
    }, database);
    pendingTokenIds.push(id);
    maskedPending++;
  }

  let repaired: AccountTokenRow | null;
  if (receiptOnly) {
    // 没有上游清单时，不修复或改写现有默认令牌和账号凭据。
    repaired = existing.find((row) => row.isDefault) ?? null;
  } else if (createdToken?.enabled && newTokenOptions?.isDefault) {
    await setDefaultInTransaction(database, createdToken, owner.apiToken);
    repaired = createdToken;
  } else {
    repaired = await repairDefaultTokenForDatabase(accountId, database);
  }

  return {
    created: insertedRows.length + (pendingCreation ? 1 : 0),
    ...(deferred ? { deferred } : {}),
    ...(newTokenOptions ? { createdTokenIds: createdToken ? [createdToken.id] : [] } : {}),
    ...(createdToken ? { createdTokenEnabled: createdToken.enabled === true } : {}),
    updated,
    maskedPending,
    pendingTokenIds,
    total: existing.length + (pendingCreation ? 1 : 0),
    defaultTokenId: repaired?.id || null,
  };
}

export { withTokenOwnerTransaction };

const ACCOUNT_TOKEN_SYNC_WAIT_MS = 15_000;

/** 排队超时，操作没有执行。 */
export class AccountTokenSyncBusyError extends Error {
  constructor() {
    super('这个账号正在新建或同步令牌，请稍后再试');
    this.name = 'AccountTokenSyncBusyError';
  }
}

const tokenSyncQueues = new Map<number, Promise<unknown>>();

/**
 * 同一账号“在站点新建令牌并同步”“普通同步”“发现 Key”依次执行。
 * 否则别的同步会在新建之后抢先导入，漏掉用户选择的停用和模型范围。
 *
 * 只限制排队时间：没轮到就抛出 `AccountTokenSyncBusyError`，操作不会再执行。已经开始的操作不会被中断，
 * 站点新建令牌没有结果之前也不放行后面的同步。不可重入，持有时不要再次调用。
 */
export async function withAccountTokenSyncLock<T>(
  accountId: number,
  operation: () => Promise<T>,
  waitTimeoutMs = ACCOUNT_TOKEN_SYNC_WAIT_MS,
): Promise<T> {
  const previous = tokenSyncQueues.get(accountId);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let abandoned = false;
  const current = (previous ?? Promise.resolve()).then(() => {
    clearTimeout(timer);
    if (abandoned) throw new AccountTokenSyncBusyError();
    return operation();
  });
  const settled: Promise<unknown> = current.catch(() => undefined).then(() => {
    if (tokenSyncQueues.get(accountId) === settled) tokenSyncQueues.delete(accountId);
  });
  tokenSyncQueues.set(accountId, settled);
  if (!previous) return current;
  return Promise.race([current, new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      abandoned = true;
      reject(new AccountTokenSyncBusyError());
    }, waitTimeoutMs);
  })]);
}

export function ensureDefaultTokenForAccount(accountId: number, tokenValue: string, options?: { name?: string; source?: string; enabled?: boolean; tokenGroup?: string | null; chosenByUser?: boolean; expectedIdentityRevision?: number }): Promise<number | null> {
  return withTokenOwnerTransaction(accountId, options?.expectedIdentityRevision, (database, owner) => ensureDefaultTokenForAccountInTransaction(accountId, tokenValue, options, database, owner));
}

export function repairDefaultToken(accountId: number) {
  return withTokenOwnerTransaction(accountId, undefined, (database) => repairDefaultTokenForDatabase(accountId, database));
}

export function syncTokensFromUpstream(accountId: number, upstreamTokens: UpstreamApiToken[], expectedIdentityRevision?: number, newTokenOptions?: NewAccountTokenOptions) {
  return withTokenOwnerTransaction(accountId, expectedIdentityRevision, (database, owner) => syncTokensFromUpstreamInTransaction(database, owner, upstreamTokens, newTokenOptions));
}
