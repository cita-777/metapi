import { describe, expect, it } from 'vitest';
import { ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS } from './accountTokenSchemaCompatibility.js';
import { PROXY_FILE_COLUMN_COMPATIBILITY_SPECS } from './proxyFileSchemaCompatibility.js';
import { ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS } from './routeGroupingSchemaCompatibility.js';
import { SITE_COLUMN_COMPATIBILITY_SPECS, SITE_TABLE_COMPATIBILITY_SPECS } from './siteSchemaCompatibility.js';
import { classifyLegacyCompatMutation } from './legacySchemaCompat.js';

describe('legacy schema compat boundary', () => {
  it('accepts mutations declared by the feature compatibility specs in every dialect', () => {
    const columns = [
      ...ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS,
      ...PROXY_FILE_COLUMN_COMPATIBILITY_SPECS,
      ...ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS,
      ...SITE_COLUMN_COMPATIBILITY_SPECS,
    ];
    const statements = [
      ...columns.flatMap((spec) => Object.values(spec.addSql)),
      ...SITE_TABLE_COMPATIBILITY_SPECS.flatMap((spec) => Object.values(spec.createSql)),
    ];
    for (const statement of statements) {
      expect(classifyLegacyCompatMutation(statement), statement).toBe('legacy');
    }
  });

  it('allows only explicitly registered legacy upgrade shims', () => {
    expect(classifyLegacyCompatMutation('ALTER TABLE proxy_logs ADD COLUMN billing_details text;')).toBe('legacy');
    expect(classifyLegacyCompatMutation('ALTER TABLE proxy_logs ADD COLUMN is_stream integer;')).toBe('legacy');
    expect(classifyLegacyCompatMutation('ALTER TABLE proxy_logs ADD COLUMN first_byte_latency_ms integer;')).toBe('legacy');
    expect(classifyLegacyCompatMutation('ALTER TABLE proxy_logs ADD COLUMN client_app_id text;')).toBe('legacy');
    expect(classifyLegacyCompatMutation('CREATE INDEX proxy_logs_client_app_id_created_at_idx ON proxy_logs(client_app_id, created_at);')).toBe('legacy');
    expect(classifyLegacyCompatMutation('UPDATE "sites" SET "use_system_proxy" = FALSE WHERE "use_system_proxy" IS NULL')).toBe('legacy');
    expect(classifyLegacyCompatMutation('ALTER TABLE sites ADD COLUMN brand_new_column text;')).toBe('forbidden');
    expect(classifyLegacyCompatMutation('UPDATE "sites" SET "brand_new_column" = 1')).toBe('forbidden');
  });
});
