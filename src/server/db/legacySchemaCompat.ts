import {
  ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS,
  ensureAccountTokenSchemaCompatibility,
  type AccountTokenSchemaInspector,
} from './accountTokenSchemaCompatibility.js';
import {
  ensureProxyFileSchemaCompatibility,
  PROXY_FILE_COLUMN_COMPATIBILITY_SPECS,
  PROXY_FILE_INDEX_COMPATIBILITY_SPECS,
  PROXY_FILE_TABLE_COMPATIBILITY_SPECS,
  type ProxyFileSchemaInspector,
} from './proxyFileSchemaCompatibility.js';
import {
  ensureRouteGroupingSchemaCompatibility,
  ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS,
  ROUTE_GROUPING_TABLE_COMPATIBILITY_SPECS,
  type RouteGroupingSchemaInspector,
} from './routeGroupingSchemaCompatibility.js';
import {
  ensureSharedIndexSchemaCompatibility,
  SHARED_INDEX_COMPATIBILITY_SPECS,
  type SharedIndexSchemaInspector,
} from './sharedIndexSchemaCompatibility.js';
import {
  ensureSiteSchemaCompatibility,
  SITE_COLUMN_COMPATIBILITY_SPECS,
  SITE_TABLE_COMPATIBILITY_SPECS,
  type SiteSchemaInspector,
} from './siteSchemaCompatibility.js';

export type LegacySchemaCompatClassification = 'legacy' | 'forbidden';

export interface LegacySchemaCompatInspector extends
  SiteSchemaInspector,
  RouteGroupingSchemaInspector,
  ProxyFileSchemaInspector,
  AccountTokenSchemaInspector,
  SharedIndexSchemaInspector {}

const BOOTSTRAP_OWNED_LEGACY_TABLES = [
  'redaction_records',
  'account_tokens',
  'token_model_availability',
  'proxy_video_tasks',
  'downstream_api_keys',
  'probe_logs',
  'site_model_context',
];

const BOOTSTRAP_OWNED_LEGACY_COLUMNS = [
  'sites.status',
  'sites.unredacted',
  'sites.checkin_config',
  'checkin_logs.reward_details',
  'route_channels.token_id',
  'proxy_video_tasks.status_snapshot',
  'proxy_video_tasks.upstream_response_meta',
  'proxy_video_tasks.last_upstream_status',
  'proxy_video_tasks.last_polled_at',
  'downstream_api_keys.group_name',
  'downstream_api_keys.tags',
  'downstream_api_keys.sensitive_word_detection',
  'downstream_api_keys.model_mappings',
  'downstream_api_keys.allowed_site_ids',
  'downstream_api_keys.allowed_credential_refs',
  'route_channels.request_override_rules',
  'proxy_logs.billing_details',
  'proxy_logs.is_stream',
  'proxy_logs.first_byte_latency_ms',
  'proxy_logs.request_trace_id',
  'proxy_logs.client_family',
  'proxy_logs.client_app_id',
  'proxy_logs.client_app_name',
  'proxy_logs.client_confidence',
  'proxy_logs.downstream_api_key_id',
  'proxy_logs.token_id',
  'site_model_context.conversation_turn_limit',
];

const BOOTSTRAP_OWNED_LEGACY_INDEXES = [
  'redaction_records_created_at_idx',
  'redaction_records_site_created_at_idx',
  'token_model_availability_token_model_unique',
  'proxy_video_tasks_public_id_unique',
  'proxy_video_tasks_upstream_video_id_idx',
  'downstream_api_keys_key_unique',
  'downstream_api_keys_name_idx',
  'downstream_api_keys_enabled_idx',
  'downstream_api_keys_expires_at_idx',
  'proxy_logs_client_app_id_created_at_idx',
  'proxy_logs_client_family_created_at_idx',
  'proxy_logs_request_trace_id_created_at_idx',
  'proxy_logs_downstream_api_key_created_at_idx',
  'proxy_logs_token_id_created_at_idx',
  'probe_logs_created_at_idx',
  'probe_logs_site_created_at_idx',
  'probe_logs_account_created_at_idx',
  'probe_logs_model_created_at_idx',
  'probe_logs_status_created_at_idx',
  'site_model_context_site_model_unique',
  'site_model_context_site_id_idx',
];

function normalizeSqlText(sqlText: string): string {
  return sqlText.trim().replace(/\s+/g, ' ').toLowerCase();
}

function extractIndexName(sqlText: string): string | null {
  const match = normalizeSqlText(sqlText).match(
    /^create (?:unique )?index(?: if not exists)? [`"]?([a-z0-9_]+)[`"]?/i,
  );
  return match?.[1] ?? null;
}

const LEGACY_COMPAT_TABLES = new Set([
  ...SITE_TABLE_COMPATIBILITY_SPECS.map((spec) => spec.table),
  ...ROUTE_GROUPING_TABLE_COMPATIBILITY_SPECS.map((spec) => spec.table),
  ...PROXY_FILE_TABLE_COMPATIBILITY_SPECS.map((spec) => spec.table),
  ...BOOTSTRAP_OWNED_LEGACY_TABLES,
]);

const LEGACY_COMPAT_COLUMNS = new Set([
  ...SITE_COLUMN_COMPATIBILITY_SPECS.map((spec) => `${spec.table ?? 'sites'}.${spec.column}`),
  ...ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS.map((spec) => `${spec.table}.${spec.column}`),
  ...ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS.map((spec) => `${spec.table}.${spec.column}`),
  ...PROXY_FILE_COLUMN_COMPATIBILITY_SPECS.map((spec) => `${spec.table}.${spec.column}`),
  ...BOOTSTRAP_OWNED_LEGACY_COLUMNS,
]);

const LEGACY_COMPAT_INDEXES = new Set([
  ...SITE_TABLE_COMPATIBILITY_SPECS.flatMap((spec) => spec.postCreateSql ? Object.values(spec.postCreateSql) : [])
    .flat()
    .map((sqlText) => extractIndexName(sqlText))
    .filter((indexName): indexName is string => Boolean(indexName)),
  ...ROUTE_GROUPING_TABLE_COMPATIBILITY_SPECS.flatMap((spec) => Object.values(spec.createSql))
    .flat()
    .map((sqlText) => extractIndexName(sqlText))
    .filter((indexName): indexName is string => Boolean(indexName)),
  ...PROXY_FILE_INDEX_COMPATIBILITY_SPECS.map((spec) => spec.indexName),
  ...BOOTSTRAP_OWNED_LEGACY_INDEXES,
  ...SHARED_INDEX_COMPATIBILITY_SPECS.map((spec) => spec.indexName),
]);

const LEGACY_COMPAT_UPDATES = new Set(
  SITE_COLUMN_COMPATIBILITY_SPECS
    .flatMap((spec) => spec.normalizeSql ? Object.values(spec.normalizeSql) : [])
    .map((sqlText) => normalizeSqlText(sqlText)),
);

// Indexes the compat layer is allowed to drop. Replacing a unique index is not
// data loss, and the per-key disabled-model scope needs the old
// (site_id, model_name) uniqueness replaced by (site_id, account_id, model_name).
const LEGACY_COMPAT_DROPPABLE_INDEXES = new Set([
  'site_disabled_models_site_model_unique',
]);

export function classifyLegacyCompatMutation(sqlText: string): LegacySchemaCompatClassification {
  const normalized = normalizeSqlText(sqlText);

  if (LEGACY_COMPAT_UPDATES.has(normalized)) {
    return 'legacy';
  }

  const dropIndexMatch = normalized.match(
    /^drop index(?: if exists)? [`"]?([a-z0-9_]+)[`"]?/i,
  );
  if (dropIndexMatch) {
    return LEGACY_COMPAT_DROPPABLE_INDEXES.has(dropIndexMatch[1]) ? 'legacy' : 'forbidden';
  }

  const createTableMatch = normalized.match(/^create table if not exists [`"]?([a-z0-9_]+)[`"]?/i);
  if (createTableMatch) {
    return LEGACY_COMPAT_TABLES.has(createTableMatch[1]) ? 'legacy' : 'forbidden';
  }

  const alterTableMatch = normalized.match(
    /^alter table [`"]?([a-z0-9_]+)[`"]? add column [`"]?([a-z0-9_]+)[`"]?/i,
  );
  if (alterTableMatch) {
    const [, tableName, columnName] = alterTableMatch;
    return LEGACY_COMPAT_COLUMNS.has(`${tableName}.${columnName}`) ? 'legacy' : 'forbidden';
  }

  // MySQL gets the foreign key of a newly added column as a separate
  // ADD CONSTRAINT statement (it ignores inline REFERENCES on ADD COLUMN).
  const addConstraintMatch = normalized.match(
    /^alter table [`"]?([a-z0-9_]+)[`"]? add constraint [`"]?[a-z0-9_]+[`"]? foreign key \([`"]?([a-z0-9_]+)[`"]?\)/i,
  );
  if (addConstraintMatch) {
    const [, tableName, columnName] = addConstraintMatch;
    return LEGACY_COMPAT_COLUMNS.has(`${tableName}.${columnName}`) ? 'legacy' : 'forbidden';
  }

  const createIndexMatch = normalized.match(
    /^create (?:unique )?index(?: if not exists)? [`"]?([a-z0-9_]+)[`"]?/i,
  );
  if (createIndexMatch) {
    return LEGACY_COMPAT_INDEXES.has(createIndexMatch[1]) ? 'legacy' : 'forbidden';
  }

  return 'forbidden';
}

function assertLegacyCompatMutation(sqlText: string): void {
  if (classifyLegacyCompatMutation(sqlText) === 'forbidden') {
    throw new Error(`Forbidden legacy schema mutation: ${sqlText}`);
  }
}

export async function executeLegacyCompat(
  execute: (sqlText: string) => Promise<void>,
  sqlText: string,
): Promise<void> {
  assertLegacyCompatMutation(sqlText);
  await execute(sqlText);
}

export function executeLegacyCompatSync(
  execute: (sqlText: string) => void,
  sqlText: string,
): void {
  assertLegacyCompatMutation(sqlText);
  execute(sqlText);
}

function wrapLegacyCompatInspector(inspector: LegacySchemaCompatInspector): LegacySchemaCompatInspector {
  return {
    ...inspector,
    execute: async (sqlText: string) => {
      await executeLegacyCompat((statement) => inspector.execute(statement), sqlText);
    },
  };
}

export async function ensureLegacySchemaCompatibility(inspector: LegacySchemaCompatInspector): Promise<void> {
  const wrappedInspector = wrapLegacyCompatInspector(inspector);
  await ensureSiteSchemaCompatibility(wrappedInspector);
  await ensureRouteGroupingSchemaCompatibility(wrappedInspector);
  await ensureProxyFileSchemaCompatibility(wrappedInspector);
  await ensureAccountTokenSchemaCompatibility(wrappedInspector);
  await ensureSharedIndexSchemaCompatibility(wrappedInspector);
}
