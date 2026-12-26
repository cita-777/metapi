import { createHash, randomUUID } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { requireUnchangedSite } from './siteWriteScope.js';
import { insertAndGetById } from '../db/insertHelpers.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { AccountUpdateConflictError, lockAccountIdentity } from './accountIdentityTransaction.js';
import { repairDefaultTokenForDatabase } from './accountTokenService.js';
import { verifyTypedKey } from './accountTokenVerification.js';
import { ApiTokenCreationError, DEFAULT_API_TOKEN_NAME, type CreateApiTokenResult, type PlatformAdapter } from './platforms/base.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;
type CreateInput = {
  site: Site;
  adapter: PlatformAdapter;
  managementKey: string;
  creationId?: string;
  limitUsd?: number;
  name?: string;
  enabled?: boolean;
  isDefault?: boolean;
  modelAllowlist?: string | null;
} & ({ account: Account } | { insertAccount: (tx: typeof db) => Promise<Account> });

const pending = new Set<string>();
const duplicateMessage = '正在创建或已提交过本次操作，请先到 OpenRouter 核对，勿重复提交';

// 只允许未设置或等同于未设置的面板选项。New API 用 -1 表示永不过期，0 表示已过期。
const inactiveCreationOptions: Record<string, readonly unknown[]> = {
  remainQuota: [], unlimitedQuota: [true], expiredTime: [-1, '-1'],
  allowIps: [], modelLimitsEnabled: [false], modelLimits: [], group: [],
  source: ['manual'], // 本地创建记录固定使用 manual。
};

export function assertSupportedModelKeyOptions(body: Record<string, unknown>) {
  for (const [field, defaults] of Object.entries(inactiveCreationOptions)) {
    const raw = body[field];
    const value = typeof raw === 'string' ? raw.trim() : raw;
    if (value === undefined || value === '' || defaults.includes(value)) continue;
    const hint = field === 'remainQuota' || field === 'unlimitedQuota' ? '，请使用美元消费限额（USD）' : '';
    throw new Error(`OpenRouter 新建模型 Key 不支持字段 ${field}${hint}`);
  }
}

export function assertModelKeyCreationAllowed(site: Site) {
  if (isSiteDisabled(site.status)) throw new Error('站点已禁用，无法创建令牌');
}

/** 同一管理 Key 的并发请求在验证前合并，避免慢验证在首次创建完成后再发起一次。 */
export async function withModelKeyCreationLock<T>(managementKey: string, action: () => Promise<T>): Promise<T> {
  const fingerprint = createHash('sha256').update(managementKey).digest('hex');
  if (pending.has(fingerprint)) throw new Error(duplicateMessage);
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

  async function submit() {
    // UI 每次打开表单生成一次 ID。旧客户端没有 ID 时也合并同一短时间内的重复提交。
    const operationKey = 'model-key:' + (input.creationId ?? createHash('sha256')
      .update(JSON.stringify([site.id, account?.id, managementKey, name, limitUsd, Math.floor(Date.now() / 30_000)]))
      .digest('hex'));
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
        // 与回执写入保持相同的加锁顺序。验证期间站点变更时一并回滚登记。
        await tx.insert(operations).values(registration).run();
        await requireUnchangedSite(tx, site, 'active');
      });
    } catch (error) {
      if (error instanceof AccountUpdateConflictError) throw error;
      if (await db.select({ key: operations.operationKey }).from(operations).where(eq(operations.operationKey, operationKey)).get()) {
        throw new Error(duplicateMessage);
      }
      throw new Error('无法登记操作，未创建模型 Key');
    }
    let created: CreateApiTokenResult;
    try {
      created = await adapter.createApiToken(site.url, managementKey, undefined, { name, limitUsd });
    } catch (error) {
      if (error instanceof ApiTokenCreationError && error.outcome === 'not_created') {
        try {
          await db.delete(operations).where(submitted).run();
        } catch {
          // 释放失败时保留登记，仍向用户返回本次创建的原始错误。
        }
      }
      throw error;
    }
    if (typeof created === 'boolean') throw new Error('可能已创建，请先到 OpenRouter 核对，勿重复提交');
    try {
      return await db.transaction(async (tx: typeof db) => {
        // 与账号恢复一样先写登记，再触碰站点、账号和令牌。后续任一步失败都会回滚这次状态变更。
        const claimed = await tx.update(operations).set({ result: JSON.stringify({ committed: true }) }).where(submitted).run();
        if (claimed.changes !== 1) throw new Error();
        // 完整 Key 只返回一次。提交后仅停用站点仍须保存，平台或地址变化则要求人工核对。
        await requireUnchangedSite(tx, site);
        const owner = 'insertAccount' in input ? await input.insertAccount(tx)
          : await lockAccountIdentity(tx, input.account.id, input.account.identityRevision);
        if (owner.siteId !== site.id || owner.accessToken !== managementKey) throw new Error();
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
          afterIdentity: JSON.stringify({ accountId: owner.id, tokenId: token.id, hash: created.hash }),
          result: JSON.stringify({ committed: true, tokenId: token.id }),
        }).where(eq(operations.operationKey, operationKey)).run();
        if (saved.changes !== 1) throw new Error();
        return { account: owner, token };
      });
    } catch {
      throw new Error(`OpenRouter 已创建模型 Key「${name}」，本地保存失败或连接身份已变化，请到 OpenRouter 核对并移除该 Key`);
    }
  }
}
