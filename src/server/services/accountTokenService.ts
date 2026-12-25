import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { isAccountTokenCurrentIdentity, readAccountTokenModelAllowlist } from './accountTokenModelPolicy.js';
import { and, eq, ne } from 'drizzle-orm';
import { withAccountIdentityTransaction as withTokenOwnerTransaction } from './accountIdentityTransaction.js';
import { db, schema } from '../db/index.js';
import { getInsertedRowId } from '../db/insertHelpers.js';
import { isApiKeyConnection } from './accountExtraConfig.js';

type UpstreamApiToken = {
  name?: string | null;
  key?: string | null;
  enabled?: boolean | null;
  tokenGroup?: string | null;
};

/** 新建令牌时对本次插入的行生效。`createdDisabled` 指出用户创建时选择停用的令牌，读到完整 Key 后也不启用。 */
export type NewAccountTokenOptions = {
  modelAllowlist: string | null;
  enabled: boolean;
  createdDisabled?: { name: string; group?: string };
};

type AccountTokenRow = typeof schema.accountTokens.$inferSelect;

export { isMaskedTokenValue };

export const ACCOUNT_TOKEN_VALUE_STATUS_READY = 'ready' as const;
export const ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING = 'masked_pending' as const;
/** 创建时就选择了停用、但还没有读到完整 Key 的令牌。之后读到了也保持停用。 */
export const ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED = 'created_disabled' as const;
export type AccountTokenValueStatus =
  | typeof ACCOUNT_TOKEN_VALUE_STATUS_READY
  | typeof ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING;

export function normalizeTokenForDisplay(token?: string | null, platform?: string | null): string {
  const value = token?.trim();
  if (!value) return '';
  if (!value.toLowerCase().startsWith('sk-')) {
    return `sk-${value}`;
  }
  return value;
}

export function maskToken(token?: string | null, platform?: string | null): string {
  const value = normalizeTokenForDisplay(token, platform);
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

function normalizeMaskedTokenForCompare(token: string | null | undefined): string {
  return normalizeTokenForDisplay(token).replace(/•/g, '*');
}

function matchesMaskedTokenValue(
  fullToken: string | null | undefined,
  maskedToken: string | null | undefined,
): boolean {
  const normalizedFull = normalizeTokenForDisplay(fullToken);
  const normalizedMasked = normalizeMaskedTokenForCompare(maskedToken);
  if (!normalizedFull || !normalizedMasked) return false;

  const firstMaskIndex = normalizedMasked.indexOf('*');
  if (firstMaskIndex < 0) return normalizedFull === normalizedMasked;
  const lastMaskIndex = normalizedMasked.lastIndexOf('*');

  const prefix = normalizedMasked.slice(0, firstMaskIndex);
  const suffix = normalizedMasked.slice(lastMaskIndex + 1);
  const visiblePrefix = prefix.replace(/^sk-/i, '');
  if (!visiblePrefix && !suffix) return false;
  if (normalizedFull.length < prefix.length + suffix.length) return false;
  return normalizedFull.startsWith(prefix) && normalizedFull.endsWith(suffix);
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

async function updateAccountApiToken(accountId: number, tokenValue: string | null, database = db) {
  await database.update(schema.accounts)
    .set({ apiToken: tokenValue || null, updatedAt: new Date().toISOString() })
    .where(eq(schema.accounts.id, accountId))
    .run();
}

export async function getPreferredAccountToken(accountId: number) {
  const owner = await db.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!owner) return null;
  const tokens = await db.select()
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
  options: { name?: string; source?: string; enabled?: boolean; tokenGroup?: string | null } | undefined,
  database: typeof db,
  owner: typeof schema.accounts.$inferSelect,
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
  let target = currentTokens.find((t) => t.token === normalizedToken) || null;
  // 单凭打码值认不出是哪一个令牌。可能已有对应的待补全令牌时先不写入，由带名称和分组的同步去补全，
  // 免得绕过它的停用选择和模型范围。
  if (!target && currentTokens.some((token) => isMaskedPendingAccountToken(token)
    && matchesMaskedTokenValue(normalizedToken, token.token))) {
    return (await repairDefaultTokenForDatabase(accountId, database))?.id ?? null;
  }
  if (!target) {
    const inserted = await database.insert(schema.accountTokens)
      .values({
        accountId,
        accountIdentityRevision: owner.identityRevision,
        name: normalizeTokenName(options?.name, tokens.length + 1),
        token: normalizedToken,
        tokenGroup,
        valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
        source: options?.source || 'manual',
        enabled: options?.enabled ?? true,
        isDefault: true,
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
    await database.update(schema.accountTokens)
      .set({
        // 默认名称只用于新令牌；已有令牌的名称和分组由同步或显式编辑维护。
        tokenGroup: options?.tokenGroup === undefined ? target.tokenGroup : tokenGroup,
        valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
        source: options?.source || target.source || 'manual',
        enabled: options?.enabled ?? target.enabled,
        isDefault: true,
        updatedAt: now,
      })
      .where(eq(schema.accountTokens.id, target.id))
      .run();
  }

  if (!(options?.enabled ?? target.enabled)) {
    const preferred = await repairDefaultTokenForDatabase(accountId, database);
    return preferred?.id ?? null;
  }

  await database.update(schema.accountTokens)
    .set({ isDefault: false, updatedAt: now })
    .where(and(eq(schema.accountTokens.accountId, accountId), ne(schema.accountTokens.id, target.id)))
    .run();

  await updateAccountApiToken(accountId, normalizedToken, database);
  return target.id;
}

export async function setDefaultToken(tokenId: number): Promise<boolean> {
  const target = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
  if (!target) return false;
  return withTokenOwnerTransaction(target.accountId, target.accountIdentityRevision, async (database, owner) => {
    const current = await database.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, tokenId)).get();
    if (!current || !isUsableAccountToken(current) || !isAccountTokenCurrentIdentity(current, owner)) return false;
    const now = new Date().toISOString();
    await database.update(schema.accountTokens).set({ isDefault: false, updatedAt: now }).where(eq(schema.accountTokens.accountId, owner.id)).run();
    await database.update(schema.accountTokens).set({ isDefault: true, enabled: true, updatedAt: now }).where(eq(schema.accountTokens.id, tokenId)).run();
    await updateAccountApiToken(owner.id, current.token, database);
    return true;
  });
}

export async function repairDefaultTokenForDatabase(accountId: number, database: typeof db) {
  const tokens = await database.select()
    .from(schema.accountTokens)
    .where(eq(schema.accountTokens.accountId, accountId))
    .all();

  const owner = await database.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!owner) return null;
  const enabled = tokens.filter((token) => isUsableAccountToken(token) && isAccountTokenCurrentIdentity(token, owner));
  if (enabled.length === 0) {
    await database.update(schema.accountTokens).set({ isDefault: false }).where(eq(schema.accountTokens.accountId, accountId)).run();
    await updateAccountApiToken(accountId, null, database);
    return null;
  }

  const currentDefault = enabled.find((t) => t.isDefault) || enabled[0];
  const now = new Date().toISOString();

  await database.update(schema.accountTokens)
    .set({ isDefault: false, updatedAt: now })
    .where(eq(schema.accountTokens.accountId, accountId))
    .run();

  await database.update(schema.accountTokens)
    .set({ isDefault: true, enabled: true, updatedAt: now })
    .where(eq(schema.accountTokens.id, currentDefault.id))
    .run();

  await updateAccountApiToken(accountId, currentDefault.token, database);
  return currentDefault;
}

async function syncTokensFromUpstreamInTransaction(accountId: number, upstreamTokens: UpstreamApiToken[], database: typeof db, owner: typeof schema.accounts.$inferSelect, newTokenOptions?: NewAccountTokenOptions) {
  const now = new Date().toISOString();
  const existing = await database.select()
    .from(schema.accountTokens)
    .where(and(eq(schema.accountTokens.accountId, accountId), eq(schema.accountTokens.accountIdentityRevision, owner.identityRevision), eq(schema.accountTokens.identityStatus, 'active')))
    .all();

  const createdTokenIds: number[] = [];
  let updated = 0;
  let maskedPending = 0;
  const pendingTokenIds: number[] = [];
  let index = existing.length + 1;

  for (const upstream of upstreamTokens) {
    const tokenValue = normalizeTokenValue(upstream.key);
    if (!tokenValue) continue;
    const tokenName = normalizeTokenName(upstream.name, index);
    const enabled = upstream.enabled ?? true;
    const tokenGroup = normalizeTokenGroup(upstream.tokenGroup, tokenName);
    const nextValueStatus = isMaskedTokenValue(tokenValue)
      ? ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
      : ACCOUNT_TOKEN_VALUE_STATUS_READY;

    const byToken = existing.find((row) => (
      row.token === tokenValue
      && resolveAccountTokenValueStatus(row) === ACCOUNT_TOKEN_VALUE_STATUS_READY
    ));
    if (byToken) {
      const nextEnabled = byToken.enabled ?? enabled;
      await database.update(schema.accountTokens)
        .set({
          name: tokenName,
          tokenGroup,
          valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
          source: 'sync',
          enabled: nextEnabled,
          updatedAt: now,
        })
        .where(eq(schema.accountTokens.id, byToken.id))
        .run();
      byToken.name = tokenName;
      byToken.tokenGroup = tokenGroup;
      byToken.valueStatus = ACCOUNT_TOKEN_VALUE_STATUS_READY;
      byToken.enabled = nextEnabled;
      byToken.source = 'sync';
      byToken.updatedAt = now;
      updated++;
      continue;
    }

    const matchingReadyByMaskedValue = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
      ? existing.filter((row) => (
        resolveAccountTokenValueStatus(row) === ACCOUNT_TOKEN_VALUE_STATUS_READY
        && matchesMaskedTokenValue(row.token, tokenValue)
        && row.name === tokenName
        && sameTokenGroup(row.tokenGroup, row.name, tokenGroup, tokenName)
      ))
      : [];
    const readyMaskedMatch = matchingReadyByMaskedValue.length === 1
      ? matchingReadyByMaskedValue[0]
      : null;
    if (readyMaskedMatch) {
      const nextEnabled = readyMaskedMatch.enabled ?? enabled;
      const staleMaskedPlaceholders = existing.filter((row) => (
        row.id !== readyMaskedMatch.id
        && resolveAccountTokenValueStatus(row) === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
        && matchesMaskedTokenValue(row.token, tokenValue)
        && row.name === tokenName
        && sameTokenGroup(row.tokenGroup, row.name, tokenGroup, tokenName)
      ));

      await database.update(schema.accountTokens)
        .set({
          name: tokenName,
          tokenGroup,
          valueStatus: ACCOUNT_TOKEN_VALUE_STATUS_READY,
          source: 'sync',
          enabled: nextEnabled,
          updatedAt: now,
        })
        .where(eq(schema.accountTokens.id, readyMaskedMatch.id))
        .run();
      readyMaskedMatch.name = tokenName;
      readyMaskedMatch.tokenGroup = tokenGroup;
      readyMaskedMatch.valueStatus = ACCOUNT_TOKEN_VALUE_STATUS_READY;
      readyMaskedMatch.enabled = nextEnabled;
      readyMaskedMatch.source = 'sync';
      readyMaskedMatch.updatedAt = now;

      if (staleMaskedPlaceholders.length > 0) {
        for (const placeholder of staleMaskedPlaceholders) {
          await database.delete(schema.accountTokens)
            .where(eq(schema.accountTokens.id, placeholder.id))
            .run();
        }
        for (const placeholder of staleMaskedPlaceholders) {
          const placeholderIndex = existing.findIndex((row) => row.id === placeholder.id);
          if (placeholderIndex >= 0) {
            existing.splice(placeholderIndex, 1);
          }
        }
      }

      updated++;
      continue;
    }

    const matchingPlaceholder = existing.find((row) => (
      isMaskedPendingAccountToken(row)
      && row.name === tokenName
      && sameTokenGroup(row.tokenGroup, row.name, tokenGroup, tokenName)
    ));

    if (matchingPlaceholder) {
      const isReady = nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_READY;
      const createdDisabled = matchingPlaceholder.source === ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED;
      const nextEnabled = isReady && enabled && !createdDisabled;
      const nextSource = !isReady && createdDisabled ? ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED : 'sync';
      await database.update(schema.accountTokens)
        .set({
          name: tokenName,
          token: tokenValue,
          tokenGroup,
          valueStatus: nextValueStatus,
          source: nextSource,
          enabled: nextEnabled,
          isDefault: false,
          updatedAt: now,
        })
        .where(eq(schema.accountTokens.id, matchingPlaceholder.id))
        .run();
      matchingPlaceholder.name = tokenName;
      matchingPlaceholder.token = tokenValue;
      matchingPlaceholder.tokenGroup = tokenGroup;
      matchingPlaceholder.valueStatus = nextValueStatus;
      matchingPlaceholder.source = nextSource;
      matchingPlaceholder.enabled = nextEnabled;
      matchingPlaceholder.isDefault = false;
      matchingPlaceholder.updatedAt = now;
      updated++;
      if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
        maskedPending++;
        pendingTokenIds.push(matchingPlaceholder.id);
      }
      continue;
    }

    const requested = newTokenOptions?.createdDisabled;
    const createdDisabled = requested && nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING
      && requested.name === tokenName && (!requested.group || requested.group === tokenGroup);
    const inserted = await database.insert(schema.accountTokens)
      .values({
        accountId,
        accountIdentityRevision: owner.identityRevision,
        name: tokenName,
        token: tokenValue,
        tokenGroup,
        valueStatus: nextValueStatus,
        source: createdDisabled ? ACCOUNT_TOKEN_SOURCE_CREATED_DISABLED : 'sync',
        ...(newTokenOptions ? { modelAllowlist: newTokenOptions.modelAllowlist } : {}),
        enabled: nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_READY ? (newTokenOptions?.enabled ?? enabled) : false,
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
    createdTokenIds.push(createdRow.id);
    index++;
    if (nextValueStatus === ACCOUNT_TOKEN_VALUE_STATUS_MASKED_PENDING) {
      maskedPending++;
      pendingTokenIds.push(createdRow.id);
    }
  }

  const repaired = await repairDefaultTokenForDatabase(accountId, database);

  return {
    created: createdTokenIds.length,
    ...(newTokenOptions ? { createdTokenIds } : {}),
    updated,
    maskedPending,
    pendingTokenIds,
    total: existing.length,
    defaultTokenId: repaired?.id || null,
  };
}

export async function listTokensWithRelations(accountId?: number) {
  const base = db.select()
    .from(schema.accountTokens)
    .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id));

  const rows = accountId
    ? await base.where(eq(schema.accountTokens.accountId, accountId)).all()
    : await base.all();

  return rows
    .filter((row) => !isApiKeyConnection(row.accounts))
    .map((row) => {
    const { token, ...tokenMeta } = row.account_tokens;
    return {
      ...tokenMeta,
      modelAllowlist: readAccountTokenModelAllowlist(tokenMeta.modelAllowlist),
      valueStatus: resolveAccountTokenValueStatus(row.account_tokens),
      tokenMasked: maskToken(token, row.sites.platform),
      account: {
        id: row.accounts.id,
        username: row.accounts.username,
        status: row.accounts.status,
      },
      site: {
        id: row.sites.id,
        name: row.sites.name,
        url: row.sites.url,
        platform: row.sites.platform,
      },
    };
    });
}

export { withTokenOwnerTransaction };

const tokenSyncQueues = new Map<number, Promise<unknown>>();

/**
 * 同一账号“在站点新建令牌并同步”“普通同步”“发现 Key”依次执行。
 * 否则别的同步会在新建之后抢先导入，漏掉用户选择的停用和模型范围。
 */
export async function withAccountTokenSyncLock<T>(accountId: number, operation: () => Promise<T>): Promise<T> {
  const current = (tokenSyncQueues.get(accountId) ?? Promise.resolve()).then(operation);
  const settled = current.catch(() => undefined);
  tokenSyncQueues.set(accountId, settled);
  try {
    return await current;
  } finally {
    if (tokenSyncQueues.get(accountId) === settled) tokenSyncQueues.delete(accountId);
  }
}

export function ensureDefaultTokenForAccount(accountId: number, tokenValue: string, options?: { name?: string; source?: string; enabled?: boolean; tokenGroup?: string | null; expectedIdentityRevision?: number }): Promise<number | null> {
  return withTokenOwnerTransaction(accountId, options?.expectedIdentityRevision, (database, owner) => ensureDefaultTokenForAccountInTransaction(accountId, tokenValue, options, database, owner));
}

export function repairDefaultToken(accountId: number) {
  return withTokenOwnerTransaction(accountId, undefined, (database) => repairDefaultTokenForDatabase(accountId, database));
}

export function syncTokensFromUpstream(accountId: number, upstreamTokens: UpstreamApiToken[], expectedIdentityRevision?: number, newTokenOptions?: NewAccountTokenOptions) {
  return withTokenOwnerTransaction(accountId, expectedIdentityRevision, (database, owner) => syncTokensFromUpstreamInTransaction(accountId, upstreamTokens, database, owner, newTokenOptions));
}
