import { createHash, randomUUID } from 'node:crypto';
import { and, eq, or } from 'drizzle-orm';
import { modelKeyCreationIdError } from '../contracts/sharedPayloadSchemas.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { parseRecordOrEmpty } from '../shared/values.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { AccountUpdateConflictError, lockAccountIdentity } from './accountIdentityTransaction.js';
import { repairDefaultTokenForDatabase } from './accountTokenService.js';
import { verifyTypedKey } from './accountTokenVerification.js';
import { hideCredentialEchoes } from './credentialDisplayText.js';
import { backgroundErrorSummary } from '../shared/errors.js';
import { DEFAULT_API_TOKEN_NAME, type CreateApiTokenResult, type PlatformAdapter } from './platforms/base.js';
import { OpenRouterCreationError } from './platforms/openrouter.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;
export type ModelKeyCreationOptions = { creationId: string; limitUsd?: number };

/** 上游已返回完整 Key，本地状态无法确认。只保留核对线索，不传递驱动错误或 Key。 */
export class ManagedModelKeySaveError extends Error {
  constructor(readonly keyName: string, reason: 'save_failed' | 'identity_changed' = 'save_failed') {
    super(reason === 'identity_changed'
      ? `OpenRouter 已创建模型 Key「${keyName}」，连接身份随后已变化，请先核对`
      : `OpenRouter 已创建模型 Key「${keyName}」，本地保存失败或连接身份已变化，请到 OpenRouter 核对并移除该 Key`);
  }
}

type CreateInput = ModelKeyCreationOptions & {
  site: Site;
  adapter: PlatformAdapter;
  managementKey: string;
  name?: string;
  enabled?: boolean;
  isDefault?: boolean;
  modelAllowlist?: string | null;
} & ({ account: Account } | { insertAccount: (tx: typeof db) => Promise<Account> });

// 登记仅用于证明曾关联过。调用方还须用当前身份的完整令牌重新核对摘要，不能只相信可复用的行号。
export async function readModelKeyLinks(database: typeof db, account: Account) {
  const ops = schema.resourceIdentityOperations;
  const records = await database.select({ after: ops.afterIdentity }).from(ops).where(or(
    and(eq(ops.resourceType, 'model-key'), eq(ops.resourceId, account.id), eq(ops.expectedRevision, account.identityRevision)),
    and(eq(ops.resourceType, 'site-model-key'), eq(ops.resourceId, account.siteId)),
  )).all();
  const links = new Set<string>();
  for (const { after } of records) {
    const link = parseRecordOrEmpty(after);
    if (link.accountId === account.id && typeof link.tokenId === 'number' && typeof link.hash === 'string') {
      links.add(link.tokenId + ':' + link.hash);
    }
  }
  return (id: number, hash: string) => links.has(id + ':' + hash);
}

function modelKeyIdentity(accountId: number, tokenId: number, hash?: string) {
  return JSON.stringify({ accountId, tokenId, hash });
}

export async function recordModelKeyLink(tx: typeof db, account: Account, tokenId: number, hash: string) {
  await tx.insert(schema.resourceIdentityOperations).values({
    operationKey: 'model-key-link:' + randomUUID(), resourceType: 'model-key', resourceId: account.id,
    expectedRevision: account.identityRevision, beforeIdentity: '{}', afterIdentity: modelKeyIdentity(account.id, tokenId, hash),
    result: JSON.stringify({ committed: true, tokenId }), createdAt: new Date().toISOString(),
  }).run();
}

const pending = new Set<string>();
export class DuplicateModelKeyCreation extends Error {
  readonly code = 'unconfirmed';

  constructor() {
    super('正在创建或已提交过本次操作，请先到 OpenRouter 核对，勿重复提交');
  }
}

// 只允许未设置或等同于未设置的面板选项。New API 用 -1 表示永不过期，0 表示已过期。
const inactiveCreationOptions: Record<string, readonly unknown[]> = {
  remainQuota: [], unlimitedQuota: [true], expiredTime: [-1, '-1'],
  allowIps: [], modelLimitsEnabled: [false], modelLimits: [], group: [],
  source: ['manual'], // 本地创建记录固定使用 manual。
};

// 自动创建的首个令牌会启用并成为默认项，自定义选项由令牌页处理。
const automaticCreationOptions: Record<string, readonly unknown[]> = {
  ...inactiveCreationOptions, enabled: [true], isDefault: [true], name: [DEFAULT_API_TOKEN_NAME], token: [],
};

export function requireModelKeyCreationOptions(
  body: Record<string, unknown> & Partial<ModelKeyCreationOptions>,
  entry: 'account' | 'token',
): ModelKeyCreationOptions {
  // 两个路由已校验 UUID 格式，只有实际新建时才要求提供。
  if (!body.creationId) throw new Error(modelKeyCreationIdError);
  if (entry === 'account' && body.modelAllowlist != null && (!Array.isArray(body.modelAllowlist) || body.modelAllowlist.length > 0)) {
    throw new Error('自动创建模型 Key 不支持 modelAllowlist，请先创建，再到令牌页设置模型范围');
  }
  const options = entry === 'account' ? automaticCreationOptions : inactiveCreationOptions;
  for (const [field, defaults] of Object.entries(options)) {
    const raw = body[field];
    const value = typeof raw === 'string' ? raw.trim() : raw;
    if (value === undefined || value === '' || defaults.includes(value)) continue;
    if (!(field in inactiveCreationOptions)) {
      throw new Error(`自动创建模型 Key 不支持字段 ${field}，请到令牌页新建或粘贴`);
    }
    const hint = field === 'remainQuota' || field === 'unlimitedQuota' ? '，请使用美元消费限额（USD）' : '';
    throw new Error(`OpenRouter 新建模型 Key 不支持字段 ${field}${hint}`);
  }
  return { creationId: body.creationId, limitUsd: body.limitUsd };
}

export function assertModelKeyCreationAllowed(site: Site) {
  if (isSiteDisabled(site.status)) throw new Error('站点已禁用，无法创建令牌');
}

/** 同一管理 Key 的并发请求在验证前合并，避免慢验证在首次创建完成后再发起一次。 */
export async function withModelKeyCreationLock<T>(managementKey: string, action: () => Promise<T>): Promise<T> {
  const fingerprint = createHash('sha256').update(managementKey).digest('hex');
  if (pending.has(fingerprint)) throw new DuplicateModelKeyCreation();
  pending.add(fingerprint);
  try {
    return await action();
  } finally {
    pending.delete(fingerprint);
  }
}

/** 只有两个显式创建入口可调用。提交前登记操作，网络调用不占用数据库事务。 */
export async function createManagedModelKey(input: CreateInput) {
  const { site, adapter, managementKey, limitUsd } = input;
  assertModelKeyCreationAllowed(site);
  const account = 'account' in input ? input.account : undefined;
  const name = input.name?.trim() || DEFAULT_API_TOKEN_NAME;
  if (name.includes(managementKey) || /sk-or-/i.test(name)) throw new Error('请填写不含 Key 的名称');
  if (account) {
    return withModelKeyCreationLock(managementKey, async () => {
      await verifyTypedKey(site, adapter, managementKey, 'session');
      return submit();
    });
  }
  // 新连接从校验开始就在 createManualAccount 的同一把锁中。
  return submit();

  function requireVerifiedOwner(owner: Account) {
    if (owner.siteId !== site.id || owner.accessToken !== managementKey) {
      throw new AccountUpdateConflictError('连接身份已变更，请重新读取并验证');
    }
  }

  async function submit() {
    const operationKey = 'model-key:' + input.creationId;
    const operations = schema.resourceIdentityOperations;
    // 恢复备份后，同一表单 ID 可能已被另一笔提交复用。
    const registration = {
      operationKey, resourceType: account ? 'model-key' : 'site-model-key', resourceId: account?.id ?? site.id,
      expectedRevision: account?.identityRevision ?? 0, beforeIdentity: '{}', afterIdentity: '{}',
      result: JSON.stringify({ submitted: true, submissionId: randomUUID() }), createdAt: new Date().toISOString(),
    };
    const submitted = and(
      eq(operations.operationKey, operationKey),
      eq(operations.resourceId, registration.resourceId), eq(operations.expectedRevision, registration.expectedRevision),
      exactTextMatch(operations.resourceType, registration.resourceType, runtimeDbDialect),
      exactTextMatch(operations.beforeIdentity, registration.beforeIdentity, runtimeDbDialect),
      exactTextMatch(operations.afterIdentity, registration.afterIdentity, runtimeDbDialect),
      exactTextMatch(operations.result, registration.result, runtimeDbDialect),
      exactTextMatch(operations.createdAt, registration.createdAt, runtimeDbDialect),
    );
    try {
      await db.transaction(async (tx: typeof db) => {
        // 登记、站点、已有连接依次加锁，验证期间的变更会让登记一起回滚。
        await tx.insert(operations).values(registration).run();
        await requireUnchangedSite(tx, site, 'active');
        if (account) requireVerifiedOwner(await lockAccountIdentity(tx, account.id, account.identityRevision));
      });
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) throw error;
      if (await db.select({ key: operations.operationKey }).from(operations).where(eq(operations.operationKey, operationKey)).get()) {
        throw new DuplicateModelKeyCreation();
      }
      throw new Error('无法登记操作，未创建模型 Key');
    }
    let created: CreateApiTokenResult;
    try {
      created = await adapter.createApiToken(site.url, managementKey, undefined, { name, limitUsd });
    } catch (error) {
      if (!(error instanceof OpenRouterCreationError)) throw new OpenRouterCreationError();
      if (error.outcome === 'not_created') {
        try {
          await db.delete(operations).where(submitted).run();
        } catch (releaseError) {
          console.warn('[model-key] 释放创建登记失败', backgroundErrorSummary(releaseError));
        }
      }
      throw error;
    }
    if (typeof created === 'boolean') throw new OpenRouterCreationError();
    try {
      return await db.transaction(async (tx: typeof db) => {
        // 与账号恢复一样先写登记，再触碰站点、账号和令牌。后续任一步失败都会回滚这次状态变更。
        const claimed = await tx.update(operations).set({ result: JSON.stringify({ committed: true }) }).where(submitted).run();
        if (claimed.changes !== 1) throw new Error();
        // 完整 Key 只返回一次。提交后仅停用站点仍须保存，平台或地址变化则要求人工核对。
        await requireUnchangedSite(tx, site);
        const owner = 'insertAccount' in input ? await input.insertAccount(tx)
          : await lockAccountIdentity(tx, input.account.id, input.account.identityRevision);
        requireVerifiedOwner(owner);
        if (input.isDefault && input.enabled !== false) {
          await tx.update(schema.accountTokens).set({ isDefault: false }).where(eq(schema.accountTokens.accountId, owner.id)).run();
        }
        const token = await insertAndGetById<typeof schema.accountTokens.$inferSelect>({
          txDb: tx, table: schema.accountTokens, idColumn: schema.accountTokens.id,
          values: {
            accountId: owner.id, accountIdentityRevision: owner.identityRevision,
            token: created.key, name, enabled: input.enabled ?? true, isDefault: input.isDefault ?? false,
            modelAllowlist: input.modelAllowlist, source: 'manual',
          },
          insertErrorMessage: '保存模型 Key 失败',
        });
        await repairDefaultTokenForDatabase(owner.id, tx);
        const saved = await tx.update(operations).set({
          afterIdentity: modelKeyIdentity(owner.id, token.id, created.hash),
          result: JSON.stringify({ committed: true, tokenId: token.id }),
        }).where(eq(operations.operationKey, operationKey)).run();
        if (saved.changes !== 1) throw new Error();
        return { account: owner, token };
      });
    } catch {
      const hide = hideCredentialEchoes(managementKey, account?.apiToken, created.key);
      throw new ManagedModelKeySaveError(hide(name));
    }
  }
}
