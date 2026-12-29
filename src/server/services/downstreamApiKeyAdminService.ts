import { requireInsertedRowId } from '../db/insertHelpers.js';
import type { DownstreamExcludedCredentialRef } from './downstreamPolicyTypes.js';
import { eq, inArray } from 'drizzle-orm';
import {
  downstreamCreate, downstreamEdit, downstreamKeyBatchSchema, downstreamKeyTargetSchema, maskedDownstreamKeySchema,
} from '../../shared/keyAdminContracts.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { hideCredentialEchoes } from './credentialDisplayText.js';
import { listDownstreamApiKeys, normalizeDownstreamApiKeyPayload, normalizeTagsInput, toDownstreamApiKeyPolicyView, toMaskedDownstreamApiKeyView, toPersistenceJson } from './downstreamApiKeyService.js';
import { KeyAdminError, parseKeyInput, readKeyData, readKeySecret, runKeyBatch, type SecretReadAccess } from './keyAdminAccess.js';

function maskedKey(key: ReturnType<typeof toDownstreamApiKeyPolicyView>) {
  const hide = hideCredentialEchoes(key.key);
  return maskedDownstreamKeySchema.parse({
    ...toMaskedDownstreamApiKeyView(key),
    name: hide(key.name), description: key.description && hide(key.description),
    groupName: key.groupName && hide(key.groupName), tags: key.tags.map(hide), supportedModels: key.supportedModels.map(hide),
  });
}

export function listAdminDownstreamKeys() {
  return readKeyData(async () => (await listDownstreamApiKeys()).map(maskedKey));
}

export async function readDownstreamKeySecret(input: unknown, access: SecretReadAccess) {
  const { id } = parseKeyInput(downstreamKeyTargetSchema, input);
  return readKeySecret({ kind: 'downstreamKey', id }, access, async () => {
    const row = await db.select({ key: schema.downstreamApiKeys.key }).from(schema.downstreamApiKeys)
      .where(eq(schema.downstreamApiKeys.id, id)).get();
    if (!row) throw new KeyAdminError('not_found');
    return row.key;
  });
}

export async function maintainDownstreamKeys(input: unknown, signal?: AbortSignal) {
  const command = parseKeyInput(downstreamKeyBatchSchema, input);
  const keys = schema.downstreamApiKeys;
  // 每个 ID 独立提交。追加标签必须基于加锁后的值，且不能把旧的用量或策略写回去。
  return runKeyBatch(command.ids, (id) => db.transaction(async (tx: typeof db) => {
    const where = eq(keys.id, id);
    const query = tx.select().from(keys).where(where);
    const row = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
    if (!row) throw new KeyAdminError('not_found');
    if (command.action === 'delete') {
      const deleted = await tx.delete(keys).where(where).run();
      if (deleted.changes !== 1) throw new KeyAdminError('unconfirmed');
      return 'updated';
    }

    const patch: Partial<typeof keys.$inferInsert> = {};
    if (command.action === 'resetUsage') {
      if (row.usedCost === 0 && row.usedRequests === 0) return 'unchanged';
      patch.usedCost = 0;
      patch.usedRequests = 0;
    } else if (command.action === 'updateMetadata') {
      const current = toDownstreamApiKeyPolicyView(row);
      if (command.groupOperation === 'set' && current.groupName !== command.groupName) patch.groupName = command.groupName;
      if (command.groupOperation === 'clear' && row.groupName !== null) patch.groupName = null;
      if (command.tagOperation === 'append') {
        const tags = new Map(current.tags.map((tag) => [tag.toLowerCase(), tag]));
        for (const tag of normalizeTagsInput(command.tags)) tags.set(tag.toLowerCase(), tag);
        if (tags.size > 20) throw new KeyAdminError('tag_limit');
        const next = toPersistenceJson([...tags.values()]);
        if (row.tags !== next) patch.tags = next;
      }
      if (!Object.keys(patch).length) return 'unchanged';
    } else {
      patch.enabled = command.action === 'enable';
      if (row.enabled === patch.enabled) return 'unchanged';
    }
    const updated = await tx.update(keys).set({ ...patch, updatedAt: new Date().toISOString() }).where(where).run();
    if (updated.changes !== 1) throw new KeyAdminError('unconfirmed');
    return 'updated';
  }), signal);
}

type ErrorLike = {
  message?: string;
  code?: string | number;
  cause?: unknown;
};

function getErrorChain(error: unknown): ErrorLike[] {
  const chain: ErrorLike[] = [];
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (current && typeof current === 'object' && !seen.has(current)) {
    seen.add(current);
    chain.push(current as ErrorLike);
    current = (current as ErrorLike).cause;
  }
  return chain;
}

function looksLikeUniqueViolation(error: unknown): boolean {
  const chain = getErrorChain(error);
  if (runtimeDbDialect === 'postgres') {
    return chain.some((entry) => {
      const message = entry.message || '';
      const code = String(entry.code || '');
      return code === '23505'
        || (message.includes('duplicate key value violates unique constraint')
          && message.includes('downstream_api_keys_key_unique'));
    });
  }
  return chain.some((entry) => {
    const message = entry.message || '';
    const code = String(entry.code || '');
    return code === 'ER_DUP_ENTRY' || code === '1062'
      || code === 'SQLITE_CONSTRAINT'
      || code === 'SQLITE_CONSTRAINT_UNIQUE'
      || (message.includes('UNIQUE constraint failed') && message.includes('downstream_api_keys.key'));
  });
}

async function validatePolicyReferences(tx: typeof db, input: {
  allowedRouteIds: number[];
  siteWeightMultipliers: Record<number, number>;
  excludedSiteIds: number[];
  excludedCredentialRefs: DownstreamExcludedCredentialRef[];
}): Promise<string | null> {
  const routeIds = input.allowedRouteIds || [];
  if (routeIds.length > 0) {
    const rows = await tx.select({ id: schema.tokenRoutes.id })
      .from(schema.tokenRoutes)
      .where(inArray(schema.tokenRoutes.id, routeIds))
      .all();
    const existingIds = new Set(rows.map((row: { id: number }) => Number(row.id)));
    const missingIds = routeIds.filter((id) => !existingIds.has(id));
    if (missingIds.length > 0) {
      return `allowedRouteIds 包含不存在的路由: ${missingIds.join(', ')}`;
    }
  }

  const weightedSiteIds = Object.keys(input.siteWeightMultipliers || {})
    .map((key) => Number(key))
    .filter((value) => Number.isFinite(value) && value > 0)
    .map((value) => Math.trunc(value));
  const excludedSiteIds = (input.excludedSiteIds || [])
    .filter((value) => Number.isFinite(value) && value > 0)
    .map((value) => Math.trunc(value));
  const siteIds = Array.from(new Set([...weightedSiteIds, ...excludedSiteIds]));
  if (siteIds.length > 0) {
    const rows = await tx.select({ id: schema.sites.id })
      .from(schema.sites)
      .where(inArray(schema.sites.id, siteIds))
      .all();
    const existingIds = new Set(rows.map((row: { id: number }) => Number(row.id)));
    const missingIds = siteIds.filter((id) => !existingIds.has(id));
    if (missingIds.length > 0) {
      return `策略中包含不存在的站点: ${missingIds.join(', ')}`;
    }
  }

  const credentialRefs = input.excludedCredentialRefs || [];
  const accountTokenRefs = credentialRefs.filter((ref): ref is Extract<DownstreamExcludedCredentialRef, { kind: 'account_token' }> => ref.kind === 'account_token');
  if (accountTokenRefs.length > 0) {
    const tokenIds = Array.from(new Set(accountTokenRefs.map((ref) => ref.tokenId)));
    const rows = await tx.select({
      tokenId: schema.accountTokens.id,
      accountId: schema.accounts.id,
      siteId: schema.accounts.siteId,
    })
      .from(schema.accountTokens)
      .innerJoin(schema.accounts, eq(schema.accountTokens.accountId, schema.accounts.id))
      .where(inArray(schema.accountTokens.id, tokenIds))
      .all();
    const tokenById = new Map<number, { tokenId: number; accountId: number; siteId: number }>(
      rows.map((row: { tokenId: number; accountId: number; siteId: number }) => [Number(row.tokenId), {
        tokenId: Number(row.tokenId),
        accountId: Number(row.accountId),
        siteId: Number(row.siteId),
      }]),
    );
    for (const ref of accountTokenRefs) {
      const matched = tokenById.get(ref.tokenId);
      if (!matched) {
        return `excludedCredentialRefs 包含不存在的令牌: ${ref.tokenId}`;
      }
      if (Number(matched.accountId) !== ref.accountId || Number(matched.siteId) !== ref.siteId) {
        return `excludedCredentialRefs 中的 account_token 引用与账号/站点不匹配: ${ref.tokenId}`;
      }
    }
  }

  const defaultApiKeyRefs = credentialRefs.filter((ref): ref is Extract<DownstreamExcludedCredentialRef, { kind: 'default_api_key' }> => ref.kind === 'default_api_key');
  if (defaultApiKeyRefs.length > 0) {
    const accountIds = Array.from(new Set(defaultApiKeyRefs.map((ref) => ref.accountId)));
    const rows = await tx.select({
      accountId: schema.accounts.id,
      siteId: schema.accounts.siteId,
      apiToken: schema.accounts.apiToken,
    })
      .from(schema.accounts)
      .where(inArray(schema.accounts.id, accountIds))
      .all();
    const accountById = new Map<number, { accountId: number; siteId: number; apiToken: string | null }>(
      rows.map((row: { accountId: number; siteId: number; apiToken: string | null }) => [Number(row.accountId), {
        accountId: Number(row.accountId),
        siteId: Number(row.siteId),
        apiToken: row.apiToken,
      }]),
    );
    for (const ref of defaultApiKeyRefs) {
      const matched = accountById.get(ref.accountId);
      if (!matched) {
        return `excludedCredentialRefs 包含不存在的账号: ${ref.accountId}`;
      }
      if (Number(matched.siteId) !== ref.siteId) {
        return `excludedCredentialRefs 中的 default_api_key 引用与站点不匹配: ${ref.accountId}`;
      }
      if (!(matched.apiToken || '').trim()) {
        return `excludedCredentialRefs 中的 default_api_key 账号缺少默认 API Key: ${ref.accountId}`;
      }
    }
  }

  return null;
}

/** 已校验的数字 ID 和固定文案，不能把驱动的 SQL 或参数交给客户端。 */
export class KeyPolicyError extends Error {}

export async function saveDownstreamKey(input: unknown, edit: boolean) {
  const command = edit ? parseKeyInput(downstreamEdit, input) : { id: undefined, patch: parseKeyInput(downstreamCreate, input) };
  const keys = schema.downstreamApiKeys;
  try {
    return await db.transaction(async (tx: typeof db) => {
      let id = command.id;
      let current: ReturnType<typeof toDownstreamApiKeyPolicyView> | undefined;
      if (id) {
        const query = tx.select().from(keys).where(eq(keys.id, id));
        const row = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
        if (!row) throw new KeyAdminError('not_found');
        current = toDownstreamApiKeyPolicyView(row);
      }
      let values: ReturnType<typeof normalizeDownstreamApiKeyPayload>;
      try {
        values = normalizeDownstreamApiKeyPayload({ ...current, ...command.patch });
      } catch {
        throw new KeyAdminError('invalid_input');
      }
      const issue = await validatePolicyReferences(tx, values);
      if (issue) throw new KeyPolicyError(issue);
      const now = new Date().toISOString();
      const write = {
        ...values, tags: toPersistenceJson(values.tags), supportedModels: toPersistenceJson(values.supportedModels),
        allowedRouteIds: toPersistenceJson(values.allowedRouteIds), siteWeightMultipliers: toPersistenceJson(values.siteWeightMultipliers),
        excludedSiteIds: toPersistenceJson(values.excludedSiteIds), excludedCredentialRefs: toPersistenceJson(values.excludedCredentialRefs),
        updatedAt: now,
      };
      if (id) {
        await tx.update(keys).set(write).where(eq(keys.id, id)).run();
      } else {
        id = requireInsertedRowId(await tx.insert(keys).values({ ...write, createdAt: now }).run(), '创建失败');
      }
      const saved = await tx.select().from(keys).where(eq(keys.id, id)).get();
      if (!saved) throw new KeyAdminError('unconfirmed');
      return maskedKey(toDownstreamApiKeyPolicyView(saved));
    });
  } catch (error) {
    if (error instanceof KeyAdminError || error instanceof KeyPolicyError) throw error;
    throw new KeyAdminError(looksLikeUniqueViolation(error) ? 'duplicate' : 'unconfirmed');
  }
}
