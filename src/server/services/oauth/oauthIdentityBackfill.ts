import { and, eq, isNotNull, isNull, or } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../../db/index.js';
import { exactTextMatch } from '../../db/textComparison.js';
import { buildOauthIdentityBackfillPatch } from './oauthAccount.js';

let inFlightOauthIdentityBackfill: Promise<number> | null = null;

async function runOauthIdentityBackfill(): Promise<number> {
  const rows = await db.select().from(schema.accounts)
    .where(or(
      isNotNull(schema.accounts.extraConfig),
      isNull(schema.accounts.oauthProvider),
    ))
    .all();

  let updated = 0;
  for (const row of rows) {
    const patch = buildOauthIdentityBackfillPatch(row);
    if (!patch) continue;
    const saved = await db.update(schema.accounts).set({
      ...patch,
      updatedAt: new Date().toISOString(),
    }).where(and(
      eq(schema.accounts.id, row.id),
      eq(schema.accounts.identityRevision, row.identityRevision),
      exactTextMatch(schema.accounts.extraConfig, row.extraConfig, runtimeDbDialect),
      exactTextMatch(schema.accounts.oauthProvider, row.oauthProvider, runtimeDbDialect),
      exactTextMatch(schema.accounts.oauthAccountKey, row.oauthAccountKey, runtimeDbDialect),
      exactTextMatch(schema.accounts.oauthProjectId, row.oauthProjectId, runtimeDbDialect),
    )).run();
    updated += saved.changes;
  }

  return updated;
}

export async function ensureOauthIdentityBackfill(): Promise<number> {
  if (inFlightOauthIdentityBackfill) {
    return inFlightOauthIdentityBackfill;
  }

  inFlightOauthIdentityBackfill = (async () => {
    try {
      return await runOauthIdentityBackfill();
    } finally {
      inFlightOauthIdentityBackfill = null;
    }
  })();

  return inFlightOauthIdentityBackfill;
}
