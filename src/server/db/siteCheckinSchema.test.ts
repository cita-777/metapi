import { describe, expect, it } from 'vitest';
import { buildSchemaContractFromSqliteMigrations } from './schemaContract.js';
import { getTableConfig } from 'drizzle-orm/sqlite-core';
import { sites, checkinLogs } from './schema.js';

describe('custom check-in persistence', () => {
  it('stores nullable site configuration and structured reward details in both schema sources', () => {
    const contract = buildSchemaContractFromSqliteMigrations();
    expect(contract.tables.sites.columns.checkin_config).toMatchObject({ notNull: false });
    expect(contract.tables.checkin_logs.columns.reward_details).toMatchObject({ notNull: false });
    expect(getTableConfig(sites).columns.some((column) => column.name === 'checkin_config')).toBe(true);
    expect(getTableConfig(checkinLogs).columns.some((column) => column.name === 'reward_details')).toBe(true);
  });
});
