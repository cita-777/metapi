import { describe, expect, it } from 'vitest';
import { getTableColumns, getTableName } from 'drizzle-orm';
import * as schema from './schema.js';
import {
  buildSchemaContractFromSqliteMigrations,
  resolveGeneratedSchemaContractPath,
  resolveMigrationsFolder,
} from './schemaContract.js';

describe('schema contract generation', () => {
  it('Drizzle 与方言契约在相同列上执行安全整数校验', () => {
    const contract = buildSchemaContractFromSqliteMigrations();
    for (const table of Object.values(schema)) {
      const columns = contract.tables[getTableName(table)].columns;
      for (const column of Object.values(getTableColumns(table))) {
        const bigint = columns[column.name].logicalType === 'bigint';
        if (bigint) {
          expect(column.getSQLType()).toBe('integer');
          expect(column.mapFromDriverValue('4000000000')).toBe(4_000_000_000);
          expect(() => column.mapFromDriverValue('9007199254740992')).toThrow(RangeError);
          expect(() => column.mapToDriverValue(Number.MAX_SAFE_INTEGER + 1)).toThrow(RangeError);
        }
        if (column.getSQLType() === 'integer' && column.dataType === 'custom') expect(bigint).toBe(true);
      }
    }
  });

  it('captures the current schema shape from sqlite migrations', () => {
    const contract = buildSchemaContractFromSqliteMigrations();

    expect(contract.tables.sites.columns.status).toMatchObject({
      logicalType: 'text',
      notNull: true,
      primaryKey: false,
    });
    expect(contract.tables.sites.columns.checkin_preset).toMatchObject({
      logicalType: 'text',
      notNull: true,
      defaultValue: "'auto'",
    });
    expect(contract.tables.sites.columns.checkin_detection).toMatchObject({ logicalType: 'text', notNull: false });
    expect(contract.tables.account_tokens.columns.token_group).toBeDefined();
    expect(contract.tables.proxy_logs.columns.access_type_snapshot.logicalType).toBe('text');
    expect(contract.tables.insight_day_usage.columns.platform_snapshot).toMatchObject({ logicalType: 'text', defaultValue: "'unknown'" });
    expect(contract.tables.proxy_logs.columns.source_snapshot.logicalType).toBe('json');
    expect(contract.tables.account_tokens.columns.value_status).toMatchObject({
      logicalType: 'text',
      notNull: true,
      defaultValue: "'ready'",
    });
    expect(contract.tables.site_disabled_models).toBeDefined();
    expect(contract.tables.downstream_api_keys).toBeDefined();
    expect(contract.tables.proxy_files).toBeDefined();
    expect(contract.tables.admin_snapshots.columns.snapshot_key).toMatchObject({
      logicalType: 'text',
      notNull: true,
      primaryKey: false,
    });
    expect(contract.tables.proxy_video_tasks).toBeDefined();
    expect(contract.tables.route_channels.columns.source_model).toBeDefined();
    expect(contract.tables.route_channels.columns.last_selected_at).toBeDefined();
    expect(contract.tables.route_channels.columns.consecutive_fail_count).toMatchObject({
      logicalType: 'integer',
      notNull: true,
      defaultValue: '0',
    });
    expect(contract.tables.sites.columns.use_system_proxy).toMatchObject({
      logicalType: 'boolean',
      defaultValue: 'false',
    });
    expect(contract.tables.sites.columns.custom_headers_override_request_headers).toMatchObject({
      logicalType: 'boolean',
      defaultValue: 'false',
    });
    expect(contract.tables.token_routes.columns.routing_strategy).toMatchObject({
      logicalType: 'text',
      defaultValue: "'weighted'",
    });
    expect(contract.indexes).toContainEqual(
      expect.objectContaining({ name: 'sites_status_idx', table: 'sites', unique: false }),
    );
    expect(contract.uniques).toContainEqual(
      expect.objectContaining({
        name: 'site_disabled_models_site_model_unique',
        table: 'site_disabled_models',
        columns: ['site_id', 'model_name'],
      }),
    );
    expect(contract.uniques).toContainEqual(
      expect.objectContaining({
        name: 'model_availability_account_model_unique',
        table: 'model_availability',
        columns: ['account_id', 'model_name'],
      }),
    );
    expect(contract.foreignKeys).toContainEqual(
      expect.objectContaining({
        table: 'site_disabled_models',
        columns: ['site_id'],
        referencedTable: 'sites',
        referencedColumns: ['id'],
      }),
    );
    expect(contract.foreignKeys).toContainEqual(
      expect.objectContaining({
        table: 'route_channels',
        columns: ['token_id'],
        referencedTable: 'account_tokens',
        referencedColumns: ['id'],
      }),
    );
  });

  it('resolves generated assets from the Bundle root when the runner supplies one', () => {
    const env = { METAPI_RELEASE_ROOT: '/app/runtime/releases/1.2.3' };

    expect(resolveMigrationsFolder(env)).toBe('/app/runtime/releases/1.2.3/drizzle');
    expect(resolveGeneratedSchemaContractPath(env)).toBe(
      '/app/runtime/releases/1.2.3/dist/server/db/generated/schemaContract.json',
    );
  });
});
