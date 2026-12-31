import { and, eq, sql } from 'drizzle-orm';
import { db, schema } from '../db/index.js';

export class ResourceIdentityError extends Error {
  constructor(readonly statusCode: number, message: string) { super(message); }
}

export class AccountUpdateConflictError extends Error {
  readonly statusCode = 409;
}

export async function carryActiveTokensToIdentityRevision(
  database: typeof db, accountId: number, fromRevision: number, toRevision: number,
) {
  await database.update(schema.accountTokens).set({
    accountIdentityRevision: toRevision,
    revision: sql`${schema.accountTokens.revision} + 1`,
  }).where(and(
    eq(schema.accountTokens.accountId, accountId),
    eq(schema.accountTokens.accountIdentityRevision, fromRevision),
    eq(schema.accountTokens.identityStatus, 'active'),
  )).run();
}

export async function lockAccountIdentity(
  database: typeof db,
  accountId: number,
  expectedIdentityRevision: number | undefined,
): Promise<typeof schema.accounts.$inferSelect> {
  // 先锁住目标代次，再读取最新配置。额度观察和后台凭据刷新可以同时发生在同一代次。
  const locked = await database.update(schema.accounts)
    .set({ updatedAt: new Date().toISOString() })
    .where(and(
      eq(schema.accounts.id, accountId),
      expectedIdentityRevision === undefined ? undefined : eq(schema.accounts.identityRevision, expectedIdentityRevision),
    )).run();
  if (locked.changes !== 1) {
    if (expectedIdentityRevision === undefined) throw new Error('账号不存在');
    throw new AccountUpdateConflictError('账号身份已变更，丢弃旧操作结果');
  }
  const account = await database.select().from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new Error('账号不存在');
  return account;
}

export async function withAccountIdentityTransaction<T>(
  accountId: number,
  expectedIdentityRevision: number | undefined,
  operation: (database: typeof db, account: typeof schema.accounts.$inferSelect) => Promise<T>,
): Promise<T> {
  return db.transaction(async (database) => {
    const account = await lockAccountIdentity(database, accountId, expectedIdentityRevision);
    return operation(database, account);
  });
}
