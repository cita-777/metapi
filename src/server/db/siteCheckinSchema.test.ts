import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { buildSchemaContractFromSqliteMigrations } from './schemaContract.js';
import { getTableConfig } from 'drizzle-orm/sqlite-core';
import { sites, checkinLogs } from './schema.js';

const migrationsFolder = fileURLToPath(new URL('../../../drizzle/', import.meta.url));
const journal = JSON.parse(readFileSync(`${migrationsFolder}/meta/_journal.json`, 'utf8')) as {
  entries: Array<{ idx: number; tag: string; when: number }>;
};

describe('custom check-in persistence', () => {
  it('stores nullable site configuration and structured reward details in both schema sources', () => {
    const contract = buildSchemaContractFromSqliteMigrations();
    expect(contract.tables.sites.columns.checkin_config).toMatchObject({ notNull: false });
    expect(contract.tables.checkin_logs.columns.reward_details).toMatchObject({ notNull: false });
    expect(getTableConfig(sites).columns.some((column) => column.name === 'checkin_config')).toBe(true);
    expect(getTableConfig(checkinLogs).columns.some((column) => column.name === 'reward_details')).toBe(true);
  });

  it('appends the check-in migration without changing deployed journal positions', () => {
    expect(journal.entries.map((entry) => entry.idx)).toEqual(journal.entries.map((_, index) => index));
    expect(journal.entries.slice(-3).map((entry) => entry.tag)).toEqual([
      '0053_site_unredacted', '0054_redaction_records', '0055_site_custom_checkin',
    ]);
    const previous = journal.entries.at(-2)!;
    const added = journal.entries.at(-1)!;
    expect(added.when).toBeGreaterThan(previous.when);
  });

  it('upgrades a database recorded through 0054 without altering existing records', () => {
    const sqlite = new Database(':memory:');
    try {
      sqlite.exec(`
        CREATE TABLE sites (id INTEGER PRIMARY KEY, name TEXT, unredacted INTEGER DEFAULT 0);
        CREATE TABLE checkin_logs (id INTEGER PRIMARY KEY, account_id INTEGER, status TEXT, reward TEXT);
        CREATE TABLE redaction_records (id INTEGER PRIMARY KEY, masked INTEGER);
        CREATE TABLE __drizzle_migrations (id SERIAL PRIMARY KEY, hash TEXT NOT NULL, created_at NUMERIC);
        INSERT INTO sites VALUES (1, 'existing site', 1);
        INSERT INTO checkin_logs VALUES (1, 41, 'success', '2.5');
        INSERT INTO redaction_records VALUES (1, 3);
      `);
      const deployed = journal.entries.find((entry) => entry.tag === '0054_redaction_records')!;
      const deployedHash = createHash('sha256')
        .update(readFileSync(`${migrationsFolder}/${deployed.tag}.sql`)).digest('hex');
      sqlite.prepare('INSERT INTO __drizzle_migrations (hash, created_at) VALUES (?, ?)')
        .run(deployedHash, deployed.when);

      migrate(drizzle(sqlite), { migrationsFolder });

      expect(sqlite.prepare('SELECT * FROM sites').get()).toEqual({
        id: 1, name: 'existing site', unredacted: 1, checkin_config: null,
      });
      expect(sqlite.prepare('SELECT * FROM checkin_logs').get()).toEqual({
        id: 1, account_id: 41, status: 'success', reward: '2.5', reward_details: null,
      });
      expect(sqlite.prepare('SELECT * FROM redaction_records').get()).toEqual({ id: 1, masked: 3 });
      expect(sqlite.prepare('SELECT created_at FROM __drizzle_migrations ORDER BY created_at').all()).toEqual([
        { created_at: deployed.when }, { created_at: journal.entries.at(-1)!.when },
      ]);
    } finally {
      sqlite.close();
    }
  });
});
