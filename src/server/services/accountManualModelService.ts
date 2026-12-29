import { and, eq, inArray } from 'drizzle-orm';
import { db, schema, runtimeDbDialect } from '../db/index.js';
import { rebuildRoutesBestEffort } from './accountMutationWorkflow.js';

export class AccountManualModelServiceError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = 'AccountManualModelServiceError';
    this.statusCode = statusCode;
  }
}

export async function removeManualModelsFromAccount(
  accountId: number,
  modelNames: string[],
): Promise<{ deletedCount: number }> {
  const normalizedModelNames = Array.from(new Set(
    modelNames.map((modelName) => modelName.trim()).filter((modelName) => modelName.length > 0),
  ));

  const deletedCount = await db.transaction(async (tx: typeof db) => {
    const account = await tx
      .select({ id: schema.accounts.id })
      .from(schema.accounts)
      .where(eq(schema.accounts.id, accountId))
      .get();

    if (!account) {
      throw new AccountManualModelServiceError('账号不存在', 404);
    }

    if (normalizedModelNames.length === 0) {
      return 0;
    }

    const result = await tx
      .delete(schema.modelAvailability)
      .where(and(
        eq(schema.modelAvailability.accountId, accountId),
        eq(schema.modelAvailability.isManual, true),
        inArray(schema.modelAvailability.modelName, normalizedModelNames),
      ))
      .run();

    return result.changes;
  });

  if (deletedCount > 0) await rebuildRoutesBestEffort();

  return { deletedCount };
}

export async function addManualModelsToAccount(accountId: number, models: string[]) {
  const normalizedModels = [...new Set(models)];
  const account = await db.select({ id: schema.accounts.id }).from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new AccountManualModelServiceError('账号不存在', 404);
  await db.transaction(async (tx: typeof db) => {
    const checkedAt = new Date().toISOString();
    for (const modelName of normalizedModels) {
      if (runtimeDbDialect === "mysql") {
        const existing = await tx
          .select()
          .from(schema.modelAvailability)
          .where(
            and(
              eq(schema.modelAvailability.accountId, accountId),
              eq(schema.modelAvailability.modelName, modelName),
            ),
          )
          .get();

        if (existing) {
          await tx
            .update(schema.modelAvailability)
            .set({
              available: true,
              latencyMs: null,
              isManual: true,
              checkedAt,
            })
            .where(eq(schema.modelAvailability.id, existing.id))
            .run();
        } else {
          await tx
            .insert(schema.modelAvailability)
            .values({
              accountId,
              modelName,
              available: true,
              isManual: true,
              latencyMs: null,
              checkedAt,
            })
            .run();
        }
      } else {
        // SQLite / PostgreSQL path
        await tx.insert(schema.modelAvailability).values({
            accountId,
            modelName,
            available: true,
            isManual: true,
            latencyMs: null,
            checkedAt,
          })
          .onConflictDoUpdate({
            target: [
              schema.modelAvailability.accountId,
              schema.modelAvailability.modelName,
            ],
            set: {
              available: true,
              isManual: true,
              latencyMs: null,
              checkedAt,
            },
          })
          .run();
      }
    }
  });
  await rebuildRoutesBestEffort();
}
