import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

let database: typeof import('./index.js');
let directory: string;
const barrier = () => Promise.withResolvers<void>();

beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'metapi-sqlite-transactions-'));
  vi.stubEnv('DB_TYPE', 'sqlite');
  vi.stubEnv('DB_URL', join(directory, 'transactions.db'));
  vi.stubEnv('DATA_DIR', directory);
  database = await import('./index.js');
  await database.db.run(sql`CREATE TABLE transaction_probe (value TEXT NOT NULL)`);
});
beforeEach(async () => { await database.db.run(sql`DELETE FROM transaction_probe`); });
afterAll(async () => {
  await database?.closeDbConnections();
  vi.unstubAllEnvs();
  if (directory) rmSync(directory, { recursive: true, force: true });
});

async function values() {
  return await database.db.all(sql`SELECT value FROM transaction_probe ORDER BY rowid`);
}

describe('SQLite async transaction ownership', () => {
  it.each([false, true])('serializes concurrent top-level transactions after rollback=%s', async (rollback) => {
    const entered = barrier();
    const release = barrier();
    const order: string[] = [];
    const first = database.db.transaction(async (tx: typeof database.db) => {
      await tx.run(sql`INSERT INTO transaction_probe VALUES ('first')`);
      order.push('first entered');
      entered.resolve();
      await release.promise;
      order.push('first done');
      if (rollback) throw new Error('intentional rollback');
    });
    const firstResult = first.then(() => null, (error: Error) => error.message);
    await entered.promise;
    const second = database.db.transaction(async (tx: typeof database.db) => {
      order.push('second entered');
      await tx.run(sql`INSERT INTO transaction_probe VALUES ('second')`);
    });
    const secondResult = second.then(() => null, (error: Error) => error.message);
    try {
      // 调用已入队，让队列微任务执行；首笔事务由显式屏障保持开启。
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(order).toEqual(['first entered']);
    } finally { release.resolve(); await Promise.all([firstResult, secondResult]); }
    expect(await firstResult).toBe(rollback ? 'intentional rollback' : null);
    expect(await secondResult).toBeNull();
    expect(order).toEqual(['first entered', 'first done', 'second entered']);
    expect(await values()).toEqual((rollback ? ['second'] : ['first', 'second']).map((value) => [value]));
  });

  it('uses savepoints for nested transactions and keeps the outer transaction usable', async () => {
    await database.db.transaction(async (tx: typeof database.db) => {
      await tx.run(sql`INSERT INTO transaction_probe VALUES ('outer')`);
      await expect(tx.transaction(async (nested: typeof database.db) => {
        await nested.run(sql`INSERT INTO transaction_probe VALUES ('nested rollback')`);
        throw new Error('savepoint rollback');
      })).rejects.toThrow('savepoint rollback');
      await tx.transaction(async (nested: typeof database.db) => {
        await nested.run(sql`INSERT INTO transaction_probe VALUES ('nested commit')`);
      });
      await tx.run(sql`INSERT INTO transaction_probe VALUES ('outer continued')`);
    });
    expect(await values()).toEqual(['outer', 'nested commit', 'outer continued'].map((value) => [value]));
  });

  it('keeps unrelated reads and writes outside an awaiting transaction that rolls back', async () => {
    const entered = barrier();
    const release = barrier();
    const transaction = database.db.transaction(async (tx: typeof database.db) => {
      await tx.run(sql`INSERT INTO transaction_probe VALUES ('uncommitted')`);
      entered.resolve();
      await release.promise;
      throw new Error('intentional rollback');
    });
    const result = transaction.catch((error: Error) => error.message);
    await entered.promise;
    let readFinished = false;
    let writeFinished = false;
    const read = values().then((rows: unknown) => { readFinished = true; return rows; });
    const write = database.db.run(sql`INSERT INTO transaction_probe VALUES ('independent')`)
      .then(() => { writeFinished = true; });
    try {
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(readFinished).toBe(false);
      expect(writeFinished).toBe(false);
    } finally { release.resolve(); await Promise.allSettled([result, read, write]); }
    expect(await result).toBe('intentional rollback');
    expect(await read).not.toContainEqual(['uncommitted']);
    await write;
    expect(await values()).toEqual([['independent']]);
  });
});
