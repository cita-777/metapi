import { BALANCE_CNY_PER_USD } from '../../shared/officialBalance.js';
import type { ImportWarning } from '../../shared/operationResults.js';
import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';
import { configUrlText } from '../contracts/sharedPayloadSchemas.js';
import { errorMessage } from '../shared/errors.js';
import { isRecord, maskSecret } from '../shared/values.js';
import { parseSettingValue, upsertSetting } from '../db/upsertSetting.js';
import { asc, eq } from 'drizzle-orm';
import cron from 'node-cron';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { externalSqlExecutor } from '../db/dialectQueries.js';
import { requireInsertedRowId } from '../db/insertHelpers.js';
import { advanceRestoredPostgresSequences } from '../db/schemaSql.js';
import { mergeAccountExtraConfig } from './accountExtraConfig.js';
import { externalAccountTokenSource } from './accountTokenService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { RETIRED_UPSTREAM_CLEANUP_KEY } from './retiredUpstreamOwnership.js';
import { convertSitePlatformAliases, LEGACY_PAYLOAD_SITES_KEY } from './sitePlatformAliases.js';
import { LEGACY_PAYLOAD_PROTOCOL, setLegacyPayloadSites } from './payloadRules.js';
import { PLATFORM_ALIASES, detectPlatformByUrlHint, isRetiredPlatform, normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { prepareImportedRuntimeSettings } from './runtimeSettingRegistry.js';
import { commitImportedRuntimeSettings, serializeRuntimeSettingsWrite } from './runtimeSettingsService.js';
import { AdminOperationError } from './adminOperationGuard.js';
import { validateBackupAccountsSection } from './backupValidation.js';
import { isCheckinPresetSetting } from './checkinPresets/index.js';
import { invalidateSiteCaches } from './siteConfigurationService.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';
import { clearModelContextLengthCache } from './modelContextLengthCache.js';

const BACKUP_VERSION = '2.1';

export type BackupExportType = 'all' | 'accounts' | 'preferences';

export interface BackupWebdavConfig {
  enabled: boolean;
  fileUrl: string;
  username: string;
  password: string;
  exportType: BackupExportType;
  autoSyncEnabled: boolean;
  autoSyncCron: string;
}

export interface BackupWebdavConfigView {
  enabled: boolean;
  fileUrl: string;
  username: string;
  exportType: BackupExportType;
  autoSyncEnabled: boolean;
  autoSyncCron: string;
  hasPassword: boolean;
  passwordMasked: string;
}

export interface BackupWebdavState {
  lastSyncAt: string | null;
  lastError: string | null;
}

type SiteRow = typeof schema.sites.$inferSelect;
type SiteApiEndpointRow = typeof schema.siteApiEndpoints.$inferSelect;
type AccountRow = typeof schema.accounts.$inferSelect;
type AccountTokenRow = typeof schema.accountTokens.$inferSelect;
type TokenRouteRow = typeof schema.tokenRoutes.$inferSelect;
type RouteChannelRow = typeof schema.routeChannels.$inferSelect;
type RouteGroupSourceRow = typeof schema.routeGroupSources.$inferSelect;
type SiteDisabledModelRow = typeof schema.siteDisabledModels.$inferSelect;
type ModelAvailabilityRow = typeof schema.modelAvailability.$inferSelect;
type TokenModelAvailabilityRow = typeof schema.tokenModelAvailability.$inferSelect;
type ProxyLogRow = typeof schema.proxyLogs.$inferSelect;
type CheckinLogRow = typeof schema.checkinLogs.$inferSelect;
type DownstreamApiKeyRow = typeof schema.downstreamApiKeys.$inferSelect;
type SiteAnnouncementRow = typeof schema.siteAnnouncements.$inferSelect;
type SettingRow = typeof schema.settings.$inferSelect;

type BackupSiteRow = SiteRow & { legacyPayloadProtocol?: string };
type BackupAccountRow = Omit<AccountRow, 'balanceUsed' | 'lastCheckinAt' | 'lastBalanceRefresh'>
  & Partial<Pick<AccountRow, 'balanceUsed' | 'lastCheckinAt' | 'lastBalanceRefresh'>>;

type BackupRouteChannelRow = Omit<RouteChannelRow,
  'successCount'
  | 'failCount'
  | 'totalLatencyMs'
  | 'totalCost'
  | 'lastUsedAt'
  | 'lastSelectedAt'
  | 'lastFailAt'
  | 'consecutiveFailCount'
  | 'cooldownLevel'
  | 'cooldownUntil'
> & Partial<Pick<RouteChannelRow,
  'successCount'
  | 'failCount'
  | 'totalLatencyMs'
  | 'totalCost'
  | 'lastUsedAt'
  | 'lastSelectedAt'
  | 'lastFailAt'
  | 'consecutiveFailCount'
  | 'cooldownLevel'
  | 'cooldownUntil'
>>;

type BackupSiteDisabledModelRow = Pick<SiteDisabledModelRow, 'siteId' | 'modelName'>;
type BackupManualModelRow = {
  accountId: number;
  modelName: string;
};
type BackupDownstreamApiKeyRow = Pick<DownstreamApiKeyRow,
  'name'
  | 'key'
  | 'description'
  | 'groupName'
  | 'tags'
  | 'enabled'
  | 'expiresAt'
  | 'maxCost'
  | 'maxRequests'
  | 'supportedModels'
  | 'allowedRouteIds'
  | 'siteWeightMultipliers'
  | 'excludedSiteIds'
  | 'excludedCredentialRefs'
> & Partial<Pick<DownstreamApiKeyRow, 'usedCost' | 'usedRequests' | 'lastUsedAt'>>;

interface AccountsBackupSection {
  identityOperations?: Array<typeof schema.resourceIdentityOperations.$inferSelect>;
  oauthRouteUnits?: Array<typeof schema.oauthRouteUnits.$inferSelect>;
  oauthRouteUnitMembers?: Array<typeof schema.oauthRouteUnitMembers.$inferSelect>;
  sites: BackupSiteRow[];
  siteApiEndpoints?: SiteApiEndpointRow[];
  accounts: BackupAccountRow[];
  accountTokens: AccountTokenRow[];
  tokenRoutes: TokenRouteRow[];
  routeChannels: BackupRouteChannelRow[];
  routeGroupSources: RouteGroupSourceRow[];
  siteDisabledModels?: BackupSiteDisabledModelRow[];
  manualModels?: BackupManualModelRow[];
  downstreamApiKeys?: BackupDownstreamApiKeyRow[];
}

interface PreferencesBackupSection {
  settings: Array<{ key: string; value: unknown }>;
}

interface BackupFullV2 {
  version: string;
  timestamp: number;
  accounts: AccountsBackupSection;
  preferences: PreferencesBackupSection;
}

interface BackupAccountsPartialV2 {
  version: string;
  timestamp: number;
  type: 'accounts';
  accounts: AccountsBackupSection;
}

interface BackupPreferencesPartialV2 {
  version: string;
  timestamp: number;
  type: 'preferences';
  preferences: PreferencesBackupSection;
}

type BackupV2 = BackupFullV2 | BackupAccountsPartialV2 | BackupPreferencesPartialV2;

type RawBackupData = Record<string, unknown>;

type AccountRuntimeSnapshot = {
  balanceUsed: number | null;
  lastCheckinAt: string | null;
  lastBalanceRefresh: string | null;
};

type RouteChannelRuntimeSnapshot = Pick<RouteChannelRow,
  'successCount'
  | 'failCount'
  | 'totalLatencyMs'
  | 'totalCost'
  | 'lastUsedAt'
  | 'lastSelectedAt'
  | 'lastFailAt'
  | 'consecutiveFailCount'
  | 'cooldownLevel'
  | 'cooldownUntil'
>;

type ProxyLogSnapshot = ProxyLogRow & {
  accountKey: string | null;
  routeKey: string | null;
  channelKey: string | null;
  downstreamApiKeyKey: string | null;
};

type CheckinLogSnapshot = CheckinLogRow & {
  accountKey: string | null;
};

type SiteAnnouncementSnapshot = SiteAnnouncementRow & {
  siteKey: string | null;
};

type ModelAvailabilitySnapshot = ModelAvailabilityRow & {
  accountKey: string | null;
};

type TokenModelAvailabilitySnapshot = TokenModelAvailabilityRow & {
  tokenKey: string | null;
};

type DownstreamApiKeyRuntimeSnapshot = Pick<DownstreamApiKeyRow, 'usedCost' | 'usedRequests' | 'lastUsedAt'>;

interface RuntimeIdentityIndexes {
  siteKeyById: Map<number, string>;
  siteIdByKey: Map<string, number>;
  accountKeyById: Map<number, string>;
  accountIdByKey: Map<string, number>;
  tokenKeyById: Map<number, string>;
  tokenIdByKey: Map<string, number>;
  routeKeyById: Map<number, string>;
  routeIdByKey: Map<string, number>;
  channelKeyById: Map<number, string>;
  channelIdByKey: Map<string, number>;
}

interface RuntimeStateSnapshot {
  accountRuntimeByKey: Map<string, AccountRuntimeSnapshot>;
  routeChannelRuntimeByKey: Map<string, RouteChannelRuntimeSnapshot>;
  siteAnnouncements: SiteAnnouncementSnapshot[];
  nonManualAvailability: ModelAvailabilitySnapshot[];
  tokenAvailability: TokenModelAvailabilitySnapshot[];
  downstreamApiKeyRuntimeByKey: Map<string, DownstreamApiKeyRuntimeSnapshot>;
  downstreamApiKeyIdByKey: Map<string, number>;
  proxyLogs: ProxyLogSnapshot[];
  checkinLogs: CheckinLogSnapshot[];
}

export interface BackupImportResult {
  success: boolean;
  outcome: 'complete' | 'partial' | 'failed';
  committedSections: Array<'accounts' | 'preferences'>;
  routeRefresh?: { taskId: string; reused: boolean } | null;
  sectionResults: Record<'accounts' | 'preferences', 'notRequested' | 'committed' | 'failed' | 'notStarted'>;
  application: { state: 'applied' | 'pending' | 'failed'; appliedFields: string[]; pendingFields: string[]; restartRequired: boolean };
  message: string;
  allImported: boolean;
  sections: {
    accounts: boolean;
    preferences: boolean;
  };
  appliedSettings: Array<{ key: string; value: unknown }>;
  summary?: {
    importedSites: number;
    importedAccounts: number;
    importedProfiles: number;
    importedApiKeyConnections: number;
    skippedAccounts: number;
    ignoredSections: string[];
  };
  warnings?: Array<string | { code: ImportWarning }>;
}

const EXCLUDED_SETTING_KEYS = new Set<string>([
  RETIRED_UPSTREAM_CLEANUP_KEY,
  LEGACY_PAYLOAD_SITES_KEY,
  // Keep current admin login credential unchanged to avoid accidental lock-out.
  'auth_token',
  // Runtime database selection is environment-bound and must not be propagated by backups.
  'db_type',
  'db_url',
  'db_ssl',
]);
const BACKUP_WEBDAV_CONFIG_SETTING_KEY = 'backup_webdav_config_v1';
const BACKUP_WEBDAV_STATE_SETTING_KEY = 'backup_webdav_state_v1';
const BACKUP_WEBDAV_DEFAULT_AUTO_SYNC_CRON = '0 */6 * * *';
const BACKUP_WEBDAV_FETCH_TIMEOUT_MS = 15_000;
type BackupWebdavTask = ReturnType<typeof cron.schedule>;
let backupWebdavTask: BackupWebdavTask | null = null;

const DIRECT_API_PLATFORMS = new Set([
  'openai',
  'claude',
  'gemini',
  'cliproxyapi',
  'codex',
  'antigravity',
  'nodecode',
]);

function asString(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.trim();
}

function asBoolean(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value;
  return fallback;
}

function asNumber(value: unknown, fallback = 0): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function toIsoString(value: unknown): string {
  if (typeof value === 'string' && value.trim()) {
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    const d = new Date(value);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return new Date().toISOString();
}

function normalizeLegacyQuota(raw: unknown): number {
  const value = asNumber(raw, 0);
  if (!Number.isFinite(value) || value <= 0) return 0;
  // ref-all-api-hub stores quota in raw units for NewAPI-like sites.
  // Convert obvious raw values to display currency units.
  if (value >= 10_000) return value / 500_000;
  return value;
}

function resolveImportedOauthColumns(row: Pick<AccountRow, 'oauthProvider' | 'oauthAccountKey' | 'oauthProjectId' | 'extraConfig'>) {
  const oauth = getOauthInfoFromAccount(row);
  const oauthProvider = row.oauthProvider || oauth?.provider || null;
  const oauthAccountKey = row.oauthAccountKey || oauth?.accountKey || oauth?.accountId || null;
  const oauthProjectId = row.oauthProjectId || oauth?.projectId || null;
  return {
    oauthProvider,
    oauthAccountKey,
    oauthProjectId,
  };
}

// 导出和恢复都按事务内的登记判断来源，不能混用转发进程的内存缓存。
async function readBackupSites(tx: typeof db): Promise<BackupSiteRow[]> {
  const sites: SiteRow[] = await tx.select().from(schema.sites).orderBy(asc(schema.sites.id)).all();
  const ids = await readSettingValue(LEGACY_PAYLOAD_SITES_KEY, tx);
  const legacy = new Set(Array.isArray(ids) ? ids : []);
  return sites.map((site) => legacy.has(site.id) ? { ...site, legacyPayloadProtocol: LEGACY_PAYLOAD_PROTOCOL } : site);
}

// 身份有歧义时不迁移运行记录，不能按遍历顺序选中最后一条。
function uniqueIdentityKeys<T extends { id: number }>(rows: T[], keyOf: (row: T) => string | undefined) {
  const ids = new Map<string, number | null>();
  for (const row of rows) {
    const key = keyOf(row);
    if (key) ids.set(key, ids.has(key) ? null : row.id);
  }
  const keys = new Map<number, string>();
  for (const [key, id] of ids) if (id !== null) keys.set(id, key);
  return keys;
}

function buildSiteIdentityKeys(current: BackupSiteRow[], incoming: BackupSiteRow[]) {
  const conflicts = new Set<string>();
  const describe = (rows: BackupSiteRow[]) => {
    const seen = new Set<string>();
    return rows.map((site) => {
      const raw = asString(site.platform).toLowerCase();
      const panel = normalizePlatformAlias(raw) === 'new-api';
      // 已保存的 /v1 也可能是部署路径，不能再次按 API 后缀剥离。
      const key = JSON.stringify([panel ? 'new-api' : raw, analyzePrimarySiteUrl(site.url).canonicalUrl]);
      if (seen.has(key)) conflicts.add(key);
      seen.add(key);
      const source = panel && site.legacyPayloadProtocol === LEGACY_PAYLOAD_PROTOCOL ? LEGACY_PAYLOAD_PROTOCOL : raw;
      return { id: site.id, key, source };
    });
  };
  // 任一侧同址并存时，两侧都按原平台区分。单站仍允许旧平台与 New API 互相恢复。
  const before = describe(current);
  const after = describe(incoming);
  const index = (rows: typeof before) => uniqueIdentityKeys(rows, ({ key, source }) =>
    conflicts.has(key) ? JSON.stringify([key, source]) : key);
  return { current: index(before), incoming: index(after) };
}

function buildAccountIdentityKeys(accounts: BackupAccountRow[], siteKeyById: Map<number, string>) {
  return uniqueIdentityKeys(accounts, (row) => {
    const siteKey = siteKeyById.get(row.siteId);
    if (!siteKey) return undefined;
    return buildAccountIdentityKey({ ...row, ...resolveImportedOauthColumns(row), siteKey });
  });
}

function buildAccountIdentityKey(input: {
  siteKey: string;
  username?: string | null;
  accessToken?: string | null;
  apiToken?: string | null;
  oauthProvider?: string | null;
  oauthAccountKey?: string | null;
  oauthProjectId?: string | null;
}): string {
  const oauthProvider = asString(input.oauthProvider).toLowerCase();
  const oauthAccountKey = asString(input.oauthAccountKey);
  const oauthProjectId = asString(input.oauthProjectId);
  if (oauthProvider || oauthAccountKey || oauthProjectId) {
    return `oauth::${input.siteKey}::${oauthProvider}::${oauthAccountKey}::${oauthProjectId}`;
  }

  const apiToken = asString(input.apiToken);
  if (apiToken) {
    return `api::${input.siteKey}::${apiToken}`;
  }

  const accessToken = asString(input.accessToken);
  if (accessToken) {
    return `session::${input.siteKey}::${accessToken}`;
  }

  return `user::${input.siteKey}::${asString(input.username)}`;
}

function buildTokenIdentityKey(row: Pick<AccountTokenRow, 'name' | 'token' | 'tokenGroup' | 'source' | 'isDefault'>, accountKey: string): string {
  const token = asString(row.token);
  if (token) {
    return `token::${accountKey}::${token}`;
  }

  return [
    'token-meta',
    accountKey,
    asString(row.name),
    asString(row.tokenGroup),
    asString(row.source),
    row.isDefault ? '1' : '0',
  ].join('::');
}

function buildRouteIdentityKey(row: Pick<TokenRouteRow, 'modelPattern' | 'routeMode'>): string {
  return [
    asString(row.modelPattern),
    asString(row.routeMode),
  ].join('::');
}

function buildModelAvailabilityIdentityKey(accountKey: string, modelName: string): string {
  return [accountKey, asString(modelName)].join('::');
}

function buildRouteChannelIdentityKey(
  row: Pick<RouteChannelRow, 'routeId' | 'accountId' | 'tokenId' | 'sourceModel'>,
  indexes: Pick<RuntimeIdentityIndexes, 'accountKeyById' | 'tokenKeyById' | 'routeKeyById'>,
): string | null {
  const routeKey = indexes.routeKeyById.get(row.routeId);
  const accountKey = indexes.accountKeyById.get(row.accountId);
  if (!routeKey || !accountKey) return null;

  const tokenKey = row.tokenId ? (indexes.tokenKeyById.get(row.tokenId) || '') : '';
  return [routeKey, accountKey, tokenKey, asString(row.sourceModel)].join('::');
}

function buildRuntimeIdentityIndexesFromSection(section: AccountsBackupSection, siteKeyById: Map<number, string>): RuntimeIdentityIndexes {
  const siteIdByKey = new Map(Array.from(siteKeyById, ([id, key]) => [key, id]));
  const accountKeyById = buildAccountIdentityKeys(section.accounts, siteKeyById);
  const accountIdByKey = new Map(Array.from(accountKeyById, ([id, key]) => [key, id]));
  const tokenKeyById = new Map<number, string>();
  const tokenIdByKey = new Map<string, number>();
  const routeKeyById = new Map<number, string>();
  const routeIdByKey = new Map<string, number>();
  const channelKeyById = new Map<number, string>();
  const channelIdByKey = new Map<string, number>();

  for (const row of section.accountTokens) {
    const accountKey = accountKeyById.get(row.accountId);
    if (!accountKey) continue;
    const tokenKey = buildTokenIdentityKey(row, accountKey);
    tokenKeyById.set(row.id, tokenKey);
    tokenIdByKey.set(tokenKey, row.id);
  }

  for (const row of section.tokenRoutes) {
    const routeKey = buildRouteIdentityKey(row);
    routeKeyById.set(row.id, routeKey);
    routeIdByKey.set(routeKey, row.id);
  }

  for (const row of section.routeChannels) {
    const channelKey = buildRouteChannelIdentityKey(row, {
      accountKeyById,
      tokenKeyById,
      routeKeyById,
    });
    if (!channelKey) continue;
    channelKeyById.set(row.id, channelKey);
    channelIdByKey.set(channelKey, row.id);
  }

  return {
    siteKeyById,
    siteIdByKey,
    accountKeyById,
    accountIdByKey,
    tokenKeyById,
    tokenIdByKey,
    routeKeyById,
    routeIdByKey,
    channelKeyById,
    channelIdByKey,
  };
}

async function collectCurrentRuntimeStateSnapshot(database: typeof db, siteKeyById: Map<number, string>): Promise<RuntimeStateSnapshot> {
  const [
    accounts,
    accountTokens,
    tokenRoutes,
    routeChannels,
    proxyLogs,
    checkinLogs,
    siteAnnouncements,
    modelAvailability,
    tokenModelAvailability,
    downstreamApiKeys,
  ] = await Promise.all([
    database.select().from(schema.accounts).all() as Promise<AccountRow[]>,
    database.select().from(schema.accountTokens).all() as Promise<AccountTokenRow[]>,
    database.select().from(schema.tokenRoutes).all() as Promise<TokenRouteRow[]>,
    database.select().from(schema.routeChannels).all() as Promise<RouteChannelRow[]>,
    database.select().from(schema.proxyLogs).all() as Promise<ProxyLogRow[]>,
    database.select().from(schema.checkinLogs).all() as Promise<CheckinLogRow[]>,
    database.select().from(schema.siteAnnouncements).all() as Promise<SiteAnnouncementRow[]>,
    database.select().from(schema.modelAvailability).all() as Promise<ModelAvailabilityRow[]>,
    database.select().from(schema.tokenModelAvailability).all() as Promise<TokenModelAvailabilityRow[]>,
    database.select().from(schema.downstreamApiKeys).all() as Promise<DownstreamApiKeyRow[]>,
  ]);

  const accountKeyById = buildAccountIdentityKeys(accounts, siteKeyById);
  const accountRuntimeByKey = new Map<string, AccountRuntimeSnapshot>();
  for (const row of accounts) {
    const accountKey = accountKeyById.get(row.id);
    if (!accountKey) continue;
    accountRuntimeByKey.set(accountKey, {
      balanceUsed: row.balanceUsed ?? 0,
      lastCheckinAt: row.lastCheckinAt ?? null,
      lastBalanceRefresh: row.lastBalanceRefresh ?? null,
    });
  }

  const tokenKeyById = new Map<number, string>();
  for (const row of accountTokens) {
    const accountKey = accountKeyById.get(row.accountId);
    if (!accountKey) continue;
    tokenKeyById.set(row.id, buildTokenIdentityKey(row, accountKey));
  }

  const routeKeyById = new Map<number, string>();
  for (const row of tokenRoutes) {
    routeKeyById.set(row.id, buildRouteIdentityKey(row));
  }

  const channelKeyById = new Map<number, string>();
  const routeChannelRuntimeByKey = new Map<string, RouteChannelRuntimeSnapshot>();
  for (const row of routeChannels) {
    const channelKey = buildRouteChannelIdentityKey(row, {
      accountKeyById,
      tokenKeyById,
      routeKeyById,
    });
    if (!channelKey) continue;
    channelKeyById.set(row.id, channelKey);
    routeChannelRuntimeByKey.set(channelKey, {
      successCount: row.successCount,
      failCount: row.failCount,
      totalLatencyMs: row.totalLatencyMs,
      totalCost: row.totalCost,
      lastUsedAt: row.lastUsedAt ?? null,
      lastSelectedAt: row.lastSelectedAt ?? null,
      lastFailAt: row.lastFailAt ?? null,
      consecutiveFailCount: row.consecutiveFailCount,
      cooldownLevel: row.cooldownLevel,
      cooldownUntil: row.cooldownUntil ?? null,
    });
  }

  const downstreamApiKeyKeyById = new Map<number, string>();
  const downstreamApiKeyIdByKey = new Map<string, number>();
  const downstreamApiKeyRuntimeByKey = new Map<string, DownstreamApiKeyRuntimeSnapshot>();
  for (const row of downstreamApiKeys) {
    const key = asString(row.key);
    if (!key) continue;
    downstreamApiKeyKeyById.set(row.id, key);
    downstreamApiKeyIdByKey.set(key, row.id);
    downstreamApiKeyRuntimeByKey.set(key, {
      usedCost: row.usedCost ?? 0,
      usedRequests: row.usedRequests ?? 0,
      lastUsedAt: row.lastUsedAt ?? null,
    });
  }

  return {
    accountRuntimeByKey,
    routeChannelRuntimeByKey,
    siteAnnouncements: siteAnnouncements.map((row) => ({
      ...row,
      siteKey: siteKeyById.get(row.siteId) || null,
    })),
    nonManualAvailability: modelAvailability
      .filter((row) => !row.isManual)
      .map((row) => ({
        ...row,
        accountKey: accountKeyById.get(row.accountId) || null,
      })),
    tokenAvailability: tokenModelAvailability.map((row) => ({
      ...row,
      tokenKey: tokenKeyById.get(row.tokenId) || null,
    })),
    downstreamApiKeyRuntimeByKey,
    downstreamApiKeyIdByKey,
    proxyLogs: proxyLogs.map((row) => ({
      ...row,
      accountKey: row.accountId ? (accountKeyById.get(row.accountId) || null) : null,
      routeKey: row.routeId ? (routeKeyById.get(row.routeId) || null) : null,
      channelKey: row.channelId ? (channelKeyById.get(row.channelId) || null) : null,
      downstreamApiKeyKey: row.downstreamApiKeyId ? (downstreamApiKeyKeyById.get(row.downstreamApiKeyId) || null) : null,
    })),
    checkinLogs: checkinLogs.map((row) => ({
      ...row,
      accountKey: row.accountId == null ? null : accountKeyById.get(row.accountId) || null,
    })),
  };
}

function assertImportablePlatform(raw: unknown) {
  if (isRetiredPlatform(raw)) throw new Error('备份包含已停止支持的上游平台');
}

function normalizeLegacyPlatform(raw: string): string {
  assertImportablePlatform(raw);
  const value = raw.trim().toLowerCase();
  if (!value) return 'new-api';

  // 按原平台与地址分配站点 ID，避免同址的两个面板在转换前被合并。
  if (Object.hasOwn(PLATFORM_ALIASES, value)) return PLATFORM_ALIASES[value] === 'new-api' ? value : PLATFORM_ALIASES[value];
  if (value.includes('wong')) return 'new-api';
  if (value.includes(LEGACY_PAYLOAD_PROTOCOL)) return LEGACY_PAYLOAD_PROTOCOL;
  throw new Error('备份包含无法识别的上游平台');
}

// 先验证原始字段，再处理已知 API 后缀，避免截断超长路径后才校验。
function parseImportedUrl(raw: unknown): string {
  const parsed = configUrlText.safeParse(asString(raw));
  if (!parsed.success) throw new Error(`备份校验失败：${parsed.error.issues[0].message}`);
  return parsed.data;
}

function resolveImportedPlatform(rawPlatform: unknown, rawUrl: string): string {
  assertImportablePlatform(rawPlatform);
  const rawPlatformText = asString(rawPlatform).toLowerCase();
  if (rawPlatformText) return normalizeLegacyPlatform(rawPlatformText);
  return detectPlatformByUrlHint(rawUrl) ?? normalizeLegacyPlatform('');
}

function resolveImportedProfilePlatform(apiType: unknown, baseUrl: string): string {
  assertImportablePlatform(apiType);
  const normalizedType = asString(apiType).toLowerCase();
  if (normalizedType === 'openai') return 'openai';
  if (normalizedType === 'anthropic') return 'claude';
  if (normalizedType === 'google') return 'gemini';
  if (normalizedType === 'openai-compatible') {
    return detectPlatformByUrlHint(baseUrl) || 'openai';
  }
  return detectPlatformByUrlHint(baseUrl) || 'openai';
}

function pushDefaultImportedToken(
  rows: AccountTokenRow[],
  nextId: () => number,
  accountId: number,
  token: string | null,
  createdAt: string,
  updatedAt: string,
) {
  if (!token) return;
  rows.push({
    id: nextId(),
    accountId,
    name: 'default',
    token,
    tokenGroup: 'default',
    valueStatus: 'ready',
    modelAllowlist: null,
    revision: 1,
    accountIdentityRevision: 1,
    identityStatus: 'active',
    source: 'legacy',
    enabled: true,
    isDefault: true,
    createdAt,
    updatedAt,
  });
}

function buildAllApiHubV2AccountsSection(data: RawBackupData): {
  section: AccountsBackupSection;
  summary: NonNullable<BackupImportResult['summary']>;
  warnings: string[];
} | null {
  const accountsContainer = isRecord(data.accounts) ? data.accounts : null;
  if (!accountsContainer || !Array.isArray(accountsContainer.accounts)) return null;

  if (coerceAccountsSection(accountsContainer)) return null;

  const looksLikeLegacyAccountRow = accountsContainer.accounts.some((row) => (
    isRecord(row) && (
      Object.prototype.hasOwnProperty.call(row, 'site_url')
      || Object.prototype.hasOwnProperty.call(row, 'site_type')
      || Object.prototype.hasOwnProperty.call(row, 'account_info')
      || Object.prototype.hasOwnProperty.call(row, 'cookieAuth')
      || Object.prototype.hasOwnProperty.call(row, 'authType')
      || Object.prototype.hasOwnProperty.call(row, 'sub2apiAuth')
    )
  ));

  const looksLikeV2 =
    looksLikeLegacyAccountRow
    && (
      (typeof data.version === 'string' && data.version.startsWith('2'))
      || Object.prototype.hasOwnProperty.call(accountsContainer, 'last_updated')
      || Array.isArray(accountsContainer.bookmarks)
      || Array.isArray(accountsContainer.pinnedAccountIds)
      || Array.isArray(accountsContainer.orderedAccountIds)
      || (isRecord(data.apiCredentialProfiles) && Array.isArray(data.apiCredentialProfiles.profiles))
    );

  if (!looksLikeV2) return null;

  const section: AccountsBackupSection = {
    sites: [],
    accounts: [],
    accountTokens: [],
    tokenRoutes: [],
    routeChannels: [],
    routeGroupSources: [],
  };
  const siteIdByKey = new Map<string, number>();
  let nextSiteId = 1;
  let nextAccountId = 1;
  let nextTokenId = 1;
  const warnings: string[] = [];
  const ignoredSections: string[] = [];
  let importedAccounts = 0;
  let importedProfiles = 0;
  let importedApiKeyConnections = 0;
  let skippedAccounts = 0;

  const nextToken = () => nextTokenId++;
  const ensureSite = (input: {
    platform: string;
    url: string;
    name?: string;
    createdAt: string;
    updatedAt: string;
  }) => {
    const { url } = input;
    if (!url) return null;
    const key = `${input.platform}::${url}`;
    const existingId = siteIdByKey.get(key);
    if (existingId) return existingId;

    const siteId = nextSiteId++;
    siteIdByKey.set(key, siteId);
    section.sites.push({
      id: siteId,
      name: asString(input.name) || url,
      url,
      externalCheckinUrl: null,
      checkinPreset: 'auto',
      checkinDetection: null,
      platform: input.platform,
      proxyUrl: null,
      useSystemProxy: false,
      customHeaders: null,
      customHeadersOverrideRequestHeaders: false,
      preserveOriginalContent: false,
      status: 'active',
      isPinned: false,
      sortOrder: section.sites.length,
      globalWeight: 1,
      maxConcurrency: 0,
      apiKey: null,
      postRefreshProbeEnabled: false,
      postRefreshProbeModel: '',
      postRefreshProbeScope: 'single',
      postRefreshProbeLatencyThresholdMs: 0,
      createdAt: input.createdAt,
      updatedAt: input.updatedAt,
    });
    return siteId;
  };

  const addIgnoredSection = (name: string, active: boolean) => {
    if (active && !ignoredSections.includes(name)) ignoredSections.push(name);
  };

  addIgnoredSection('accounts.bookmarks', Array.isArray(accountsContainer.bookmarks) && accountsContainer.bookmarks.length > 0);
  addIgnoredSection('channelConfigs', isRecord(data.channelConfigs));
  addIgnoredSection('tagStore', isRecord(data.tagStore));

  for (const row of accountsContainer.accounts) {
    if (!isRecord(row)) continue;

    const createdAt = toIsoString(row.created_at);
    const updatedAt = toIsoString(row.updated_at);
    const rawUrl = parseImportedUrl(row.site_url);
    const platform = resolveImportedPlatform(row.site_type, rawUrl);
    const isDirectApiPlatform = DIRECT_API_PLATFORMS.has(platform);
    // 面板可能部署在 /v1，直连 API 的版本后缀仍按主站点规范处理。
    const siteUrl = analyzePrimarySiteUrl(rawUrl, { preservePath: !isDirectApiPlatform }).persistedUrl;
    const siteName = asString(row.site_name) || siteUrl;
    const authType = asString(row.authType).toLowerCase();
    const accountInfo = isRecord(row.account_info) ? row.account_info : {};
    const cookieAuth = isRecord(row.cookieAuth) ? row.cookieAuth : {};
    const sub2apiAuth = isRecord(row.sub2apiAuth) ? row.sub2apiAuth : {};
    const rawAccountId = asString(row.id) || asString(row.username) || siteName || `account-${nextAccountId}`;
    const username = asString(accountInfo.username) || asString(row.username) || rawAccountId;
    const platformUserId = asNumber(accountInfo.id, 0);
    const checkin = isRecord(row.checkIn) ? row.checkIn : {};
    const accessTokenCandidate = asString(accountInfo.access_token) || asString(row.access_token);
    const cookieSession = asString(cookieAuth.sessionCookie);

    let accessToken = '';
    let apiToken: string | null = null;
    let credentialMode: 'session' | 'apikey' | null = null;

    if (authType === 'cookie') {
      if (!cookieSession) {
        skippedAccounts += 1;
        warnings.push(`跳过 ALL-API-Hub 账号 ${rawAccountId}：cookieAuth.sessionCookie 缺失`);
        continue;
      }
      accessToken = cookieSession;
      credentialMode = 'session';
    } else if (authType === 'access_token') {
      if (!accessTokenCandidate) {
        skippedAccounts += 1;
        warnings.push(`跳过 ALL-API-Hub 账号 ${rawAccountId}：access_token 缺失`);
        continue;
      }
      if (isDirectApiPlatform) {
        accessToken = '';
        apiToken = accessTokenCandidate;
        credentialMode = 'apikey';
      } else {
        accessToken = accessTokenCandidate;
        credentialMode = 'session';
      }
    } else {
      skippedAccounts += 1;
      warnings.push(`跳过 ALL-API-Hub 账号 ${rawAccountId}：authType=${authType || 'unknown'} 不支持离线迁移`);
      continue;
    }

    const siteId = ensureSite({
      platform,
      url: siteUrl,
      name: siteName,
      createdAt,
      updatedAt,
    });
    if (!siteId) {
      skippedAccounts += 1;
      warnings.push(`跳过 ALL-API-Hub 账号 ${rawAccountId}：site_url 无效`);
      continue;
    }

    const importedBalance = normalizeLegacyQuota(accountInfo.quota);
    const importedUsed = normalizeLegacyQuota(accountInfo.today_quota_consumption);
    const importedQuota = importedBalance + importedUsed;
    const extraConfigPatch: Record<string, unknown> = {
      credentialMode,
      source: 'all-api-hub',
    };
    if (platformUserId > 0) {
      extraConfigPatch.platformUserId = platformUserId;
    }
    const refreshToken = asString(sub2apiAuth.refreshToken);
    const tokenExpiresAt = asNumber(sub2apiAuth.tokenExpiresAt, 0);
    if (refreshToken) {
      extraConfigPatch.sub2apiAuth = tokenExpiresAt > 0
        ? { refreshToken, tokenExpiresAt }
        : { refreshToken };
    }

    const accountId = nextAccountId++;
    section.accounts.push({
      id: accountId,
      siteId,
      identityRevision: 1,
      username,
      accessToken,
      apiToken,
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      balance: importedBalance,
      balanceUsed: importedUsed,
      quota: importedQuota > 0 ? importedQuota : importedBalance,
      unitCost: null,
      valueScore: 0,
      status: asBoolean(row.disabled, false) ? 'disabled' : 'active',
      isPinned: false,
      sortOrder: section.accounts.length,
      checkinEnabled: credentialMode === 'session' ? asBoolean(checkin.autoCheckInEnabled, true) : false,
      lastCheckinAt: null,
      lastBalanceRefresh: null,
      extraConfig: mergeAccountExtraConfig(undefined, extraConfigPatch),
      createdAt,
      updatedAt,
    });
    pushDefaultImportedToken(section.accountTokens, nextToken, accountId, apiToken, createdAt, updatedAt);
    if (credentialMode === 'apikey') importedApiKeyConnections += 1;
    importedAccounts += 1;
  }

  const profilesContainer = isRecord(data.apiCredentialProfiles) ? data.apiCredentialProfiles : null;
  const profiles = Array.isArray(profilesContainer?.profiles) ? profilesContainer.profiles : [];
  for (const profile of profiles) {
    if (!isRecord(profile)) continue;

    const rawBaseUrl = parseImportedUrl(profile.baseUrl);
    const baseUrl = analyzePrimarySiteUrl(rawBaseUrl).persistedUrl;
    const apiKey = asString(profile.apiKey);
    if (!baseUrl || !apiKey) {
      warnings.push(`跳过 ALL-API-Hub API 凭据 ${asString(profile.id) || asString(profile.name) || 'unknown'}：baseUrl 或 apiKey 缺失`);
      continue;
    }

    const createdAt = toIsoString(profile.createdAt);
    const updatedAt = toIsoString(profile.updatedAt);
    const platform = resolveImportedProfilePlatform(profile.apiType, rawBaseUrl);
    const siteId = ensureSite({
      platform,
      url: baseUrl,
      name: baseUrl,
      createdAt,
      updatedAt,
    });
    if (!siteId) continue;

    const accountId = nextAccountId++;
    section.accounts.push({
      id: accountId,
      siteId,
      identityRevision: 1,
      username: asString(profile.name) || asString(profile.id) || baseUrl,
      accessToken: '',
      apiToken: apiKey,
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      balance: 0,
      balanceUsed: 0,
      quota: 0,
      unitCost: null,
      valueScore: 0,
      status: 'active',
      isPinned: false,
      sortOrder: section.accounts.length,
      checkinEnabled: false,
      lastCheckinAt: null,
      lastBalanceRefresh: null,
      extraConfig: mergeAccountExtraConfig(undefined, {
        credentialMode: 'apikey',
        source: 'all-api-hub-profile',
        importedProfileId: asString(profile.id) || undefined,
      }),
      createdAt,
      updatedAt,
    });
    pushDefaultImportedToken(section.accountTokens, nextToken, accountId, apiKey, createdAt, updatedAt);
    importedApiKeyConnections += 1;
    importedProfiles += 1;
  }

  return {
    section,
    summary: {
      importedSites: section.sites.length,
      importedAccounts,
      importedProfiles,
      importedApiKeyConnections,
      skippedAccounts,
      ignoredSections,
    },
    warnings,
  };
}

function buildAccountsSectionFromRefBackup(data: RawBackupData): AccountsBackupSection | null {
  const accountsContainer = isRecord(data.accounts) ? data.accounts : null;
  const rows = Array.isArray(accountsContainer?.accounts) ? accountsContainer.accounts : null;
  if (!rows) return null;

  const sites: SiteRow[] = [];
  const accounts: AccountRow[] = [];
  const accountTokens: AccountTokenRow[] = [];
  const tokenRoutes: TokenRouteRow[] = [];
  const routeChannels: RouteChannelRow[] = [];

  const siteIdByKey = new Map<string, number>();
  let nextSiteId = 1;
  let nextAccountId = 1;
  let nextTokenId = 1;

  for (const item of rows) {
    if (!isRecord(item)) continue;

    const siteUrl = parseImportedUrl(item.site_url);
    if (!siteUrl) continue;

    const platform = normalizeLegacyPlatform(asString(item.site_type));
    const siteName = asString(item.site_name) || siteUrl;
    const siteKey = `${platform}::${siteUrl}`;

    let siteId = siteIdByKey.get(siteKey) || 0;
    if (!siteId) {
      siteId = nextSiteId++;
      siteIdByKey.set(siteKey, siteId);
      sites.push({
        id: siteId,
        name: siteName,
        url: siteUrl,
        externalCheckinUrl: null,
        checkinPreset: 'auto',
        checkinDetection: null,
        platform,
        proxyUrl: null,
        useSystemProxy: false,
        customHeaders: null,
        customHeadersOverrideRequestHeaders: false,
        preserveOriginalContent: false,
        status: 'active',
        isPinned: false,
        sortOrder: sites.length,
        globalWeight: 1,
        maxConcurrency: 0,
        apiKey: null,
        postRefreshProbeEnabled: false,
        postRefreshProbeModel: '',
        postRefreshProbeScope: 'single',
        postRefreshProbeLatencyThresholdMs: 0,
        createdAt: toIsoString(item.created_at),
        updatedAt: toIsoString(item.updated_at),
      });
    }

    const accountInfo = isRecord(item.account_info) ? item.account_info : {};
    const cookieAuth = isRecord(item.cookieAuth) ? item.cookieAuth : {};
    const authType = asString(item.authType);

    const accountAccessToken =
      asString(accountInfo.access_token)
      || asString(cookieAuth.sessionCookie)
      || asString((item as Record<string, unknown>).access_token);
    if (!accountAccessToken) continue;

    const platformUserId = asNumber(accountInfo.id, 0);
    const username = asString(accountInfo.username)
      || asString(item.username)
      || (platformUserId > 0 ? `user-${platformUserId}` : `account-${nextAccountId}`);

    let apiToken: string | null = null;
    if (authType === 'api_key') {
      apiToken = accountAccessToken;
    }

    const createdAt = toIsoString(item.created_at);
    const updatedAt = toIsoString(item.updated_at);
    const checkin = isRecord(item.checkIn) ? item.checkIn : {};
    const extraConfigPayload = {
      platformUserId: platformUserId > 0 ? platformUserId : undefined,
      authType: authType || undefined,
      source: 'ref-all-api-hub',
    };

    const accountId = nextAccountId++;
    const importedBalance = normalizeLegacyQuota(accountInfo.quota);
    const importedUsed = normalizeLegacyQuota(accountInfo.today_quota_consumption);
    const importedQuota = importedBalance + importedUsed;

    accounts.push({
      id: accountId,
      siteId,
      identityRevision: 1,
      username,
      accessToken: accountAccessToken,
      apiToken,
      oauthProvider: null,
      oauthAccountKey: null,
      oauthProjectId: null,
      balance: importedBalance,
      balanceUsed: importedUsed,
      quota: importedQuota > 0 ? importedQuota : importedBalance,
      unitCost: null,
      valueScore: 0,
      status: asBoolean(item.disabled, false) ? 'disabled' : 'active',
      isPinned: false,
      sortOrder: accounts.length,
      checkinEnabled: asBoolean(checkin.autoCheckInEnabled, true),
      lastCheckinAt: null,
      lastBalanceRefresh: null,
      extraConfig: JSON.stringify(extraConfigPayload),
      createdAt,
      updatedAt,
    });

    if (apiToken) {
      accountTokens.push({
        id: nextTokenId++,
        accountId,
        name: 'default',
        token: apiToken,
        tokenGroup: 'default',
        valueStatus: 'ready',
        modelAllowlist: null,
        revision: 1,
        accountIdentityRevision: 1,
        identityStatus: 'active',
        source: 'legacy',
        enabled: true,
        isDefault: true,
        createdAt,
        updatedAt,
      });
    }
  }

  return {
    sites,
    accounts,
    accountTokens,
    tokenRoutes,
    routeChannels,
    routeGroupSources: [],
  };
}

function buildPreferencesSectionFromRefBackup(data: RawBackupData): PreferencesBackupSection | null {
  const settings: Array<{ key: string; value: unknown }> = [];

  if (isRecord(data.preferences)) {
    settings.push({ key: 'legacy_preferences_ref_v2', value: data.preferences });
  }
  if (isRecord(data.channelConfigs)) {
    settings.push({ key: 'legacy_channel_configs_ref_v2', value: data.channelConfigs });
  }
  if (isRecord(data.tagStore)) {
    settings.push({ key: 'legacy_tag_store_ref_v2', value: data.tagStore });
  }

  if (settings.length === 0) return null;
  return { settings };
}

function isValidBackupExportType(value: unknown): value is BackupExportType {
  return value === 'all' || value === 'accounts' || value === 'preferences';
}

function isValidHttpUrl(raw: string): boolean {
  if (!raw.trim()) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function normalizeBackupWebdavConfig(raw: unknown): BackupWebdavConfig {
  const source = isRecord(raw) ? raw : {};
  const exportType = isValidBackupExportType(source.exportType) ? source.exportType : 'all';
  const autoSyncCron = typeof source.autoSyncCron === 'string' && cron.validate(source.autoSyncCron)
    ? source.autoSyncCron
    : BACKUP_WEBDAV_DEFAULT_AUTO_SYNC_CRON;

  return {
    enabled: source.enabled === true,
    fileUrl: asString(source.fileUrl),
    username: asString(source.username),
    password: typeof source.password === 'string' ? source.password : '',
    exportType,
    autoSyncEnabled: source.autoSyncEnabled === true,
    autoSyncCron,
  };
}

function normalizeBackupWebdavState(raw: unknown): BackupWebdavState {
  const source = isRecord(raw) ? raw : {};
  return {
    lastSyncAt: typeof source.lastSyncAt === 'string' && source.lastSyncAt.trim() ? source.lastSyncAt : null,
    lastError: typeof source.lastError === 'string' && source.lastError.trim() ? source.lastError : null,
  };
}

function toBackupWebdavConfigView(config: BackupWebdavConfig): BackupWebdavConfigView {
  return {
    enabled: config.enabled,
    fileUrl: config.fileUrl,
    username: config.username,
    exportType: config.exportType,
    autoSyncEnabled: config.autoSyncEnabled,
    autoSyncCron: config.autoSyncCron,
    hasPassword: config.password.length > 0,
    passwordMasked: maskSecret(config.password, 2),
  };
}

async function readSettingValue(key: string, database: typeof db = db): Promise<unknown> {
  const row = await database.select({ value: schema.settings.value }).from(schema.settings).where(eq(schema.settings.key, key)).get();
  return parseSettingValue(row?.value ?? null);
}

async function loadBackupWebdavConfig(): Promise<BackupWebdavConfig> {
  return normalizeBackupWebdavConfig(await readSettingValue(BACKUP_WEBDAV_CONFIG_SETTING_KEY));
}

async function loadBackupWebdavState(): Promise<BackupWebdavState> {
  return normalizeBackupWebdavState(await readSettingValue(BACKUP_WEBDAV_STATE_SETTING_KEY));
}

async function writeBackupWebdavState(next: BackupWebdavState) {
  await upsertSetting(BACKUP_WEBDAV_STATE_SETTING_KEY, next);
}

function resolveBackupWebdavAuthHeader(config: BackupWebdavConfig): string | null {
  if (!config.username && !config.password) return null;
  return `Basic ${Buffer.from(`${config.username}:${config.password}`).toString('base64')}`;
}

export class BackupWebdavConfigError extends Error {}

function validateBackupWebdavConfig(config: BackupWebdavConfig) {
  if (config.enabled && !isValidHttpUrl(config.fileUrl)) {
    throw new BackupWebdavConfigError('WebDAV 文件地址无效，请填写 http/https 文件 URL');
  }
  if (!isValidBackupExportType(config.exportType)) {
    throw new BackupWebdavConfigError('WebDAV 导出类型无效，仅支持 all/accounts/preferences');
  }
  if (!cron.validate(config.autoSyncCron)) {
    throw new BackupWebdavConfigError('WebDAV 自动同步 Cron 表达式无效');
  }
  if (config.autoSyncEnabled && !config.enabled) {
    throw new BackupWebdavConfigError('启用自动同步前请先启用 WebDAV 备份');
  }
}

// 只有本地生成的、无请求正文和凭据的错误可以持久化为同步状态。
class WebdavRequestError extends Error {}

async function fetchBackupWebdav(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  let timeoutHandle: ReturnType<typeof setTimeout> | null = setTimeout(() => {
    controller.abort();
  }, BACKUP_WEBDAV_FETCH_TIMEOUT_MS);

  try {
    return await fetch(url, {
      ...init,
      redirect: 'error',
      signal: controller.signal,
    });
  } catch (error: any) {
    if (error?.name === 'AbortError') {
      throw new WebdavRequestError(`WebDAV 请求超时（${Math.max(1, Math.round(BACKUP_WEBDAV_FETCH_TIMEOUT_MS / 1000))}s）`);
    }
    if (error?.message === 'fetch failed') {
      const code = ['ECONNREFUSED', 'ETIMEDOUT', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN'].includes(error.cause?.code) ? `（${error.cause.code}）` : '';
      throw new WebdavRequestError(`连不上 WebDAV 服务器${code}，请检查地址和网络`);
    }
    throw new WebdavRequestError('连不上 WebDAV 服务器，请检查地址和网络');
  } finally {
    if (timeoutHandle) {
      clearTimeout(timeoutHandle);
      timeoutHandle = null;
    }
  }
}

function stopBackupWebdavScheduler() {
  backupWebdavTask?.destroy();
  backupWebdavTask = null;
}

function exportAccountsSection(): Promise<AccountsBackupSection> {
  return db.transaction(readAccountsSection, { isolationLevel: 'repeatable read' });
}

// 同一连接顺序读取，避免令牌、创建登记和通道分属一次提交前后的两个快照。
async function readAccountsSection(tx: typeof db): Promise<AccountsBackupSection> {
  const sites = await readBackupSites(tx);
  const siteApiEndpoints: SiteApiEndpointRow[] = await tx.select().from(schema.siteApiEndpoints)
    .orderBy(asc(schema.siteApiEndpoints.siteId), asc(schema.siteApiEndpoints.sortOrder), asc(schema.siteApiEndpoints.id)).all();
  const accounts: AccountRow[] = await tx.select().from(schema.accounts).orderBy(asc(schema.accounts.id)).all();
  const accountTokens: AccountTokenRow[] = await tx.select().from(schema.accountTokens).orderBy(asc(schema.accountTokens.id)).all();
  const tokenRoutes: TokenRouteRow[] = await tx.select().from(schema.tokenRoutes).orderBy(asc(schema.tokenRoutes.id)).all();
  const routeChannels: RouteChannelRow[] = await tx.select().from(schema.routeChannels).orderBy(asc(schema.routeChannels.id)).all();
  const routeGroupSources: RouteGroupSourceRow[] = await tx.select().from(schema.routeGroupSources).orderBy(asc(schema.routeGroupSources.id)).all();
  const siteDisabledModels: SiteDisabledModelRow[] = await tx.select().from(schema.siteDisabledModels)
    .orderBy(asc(schema.siteDisabledModels.siteId), asc(schema.siteDisabledModels.modelName)).all();
  const manualModels: ModelAvailabilityRow[] = await tx.select().from(schema.modelAvailability)
    .where(eq(schema.modelAvailability.isManual, true))
    .orderBy(asc(schema.modelAvailability.accountId), asc(schema.modelAvailability.modelName)).all();
  const downstreamApiKeys: DownstreamApiKeyRow[] = await tx.select().from(schema.downstreamApiKeys)
    .orderBy(asc(schema.downstreamApiKeys.id)).all();
  const identityOperations = await tx.select().from(schema.resourceIdentityOperations).all();
  const oauthRouteUnits = await tx.select().from(schema.oauthRouteUnits).all();
  const oauthRouteUnitMembers = await tx.select().from(schema.oauthRouteUnitMembers).all();

  return {
    identityOperations, oauthRouteUnits, oauthRouteUnitMembers,
    sites,
    siteApiEndpoints,
    accounts: accounts.map(({ balanceUsed: _balanceUsed, lastCheckinAt: _lastCheckinAt, lastBalanceRefresh: _lastBalanceRefresh, ...row }) => row),
    accountTokens,
    tokenRoutes,
    routeChannels: routeChannels.map(({
      successCount: _successCount,
      failCount: _failCount,
      totalLatencyMs: _totalLatencyMs,
      totalCost: _totalCost,
      lastUsedAt: _lastUsedAt,
      lastSelectedAt: _lastSelectedAt,
      lastFailAt: _lastFailAt,
      consecutiveFailCount: _consecutiveFailCount,
      cooldownLevel: _cooldownLevel,
      cooldownUntil: _cooldownUntil,
      ...row
    }) => row),
    routeGroupSources,
    siteDisabledModels: siteDisabledModels.map((row) => ({
      siteId: row.siteId,
      modelName: row.modelName,
    })),
    manualModels: manualModels.map((row) => ({
      accountId: row.accountId,
      modelName: row.modelName,
    })),
    downstreamApiKeys: downstreamApiKeys.map(({
      id: _id,
      usedCost: _usedCost,
      usedRequests: _usedRequests,
      lastUsedAt: _lastUsedAt,
      createdAt: _createdAt,
      updatedAt: _updatedAt,
      ...row
    }) => row),
  };
}

// 偏好是完整快照。旧备份无汇率时恢复默认值，单独导入账号或更新其他设置不改汇率。
function ensureBalanceRate(settings: PreferencesBackupSection['settings']) {
  if (!settings.some((row) => row.key === 'balance_cny_per_usd')) {
    settings.push({ key: 'balance_cny_per_usd', value: BALANCE_CNY_PER_USD.default });
  }
}

async function exportPreferencesSection(): Promise<PreferencesBackupSection> {
  const settings = (await db.select().from(schema.settings).all() as SettingRow[])
    .filter((row) => !EXCLUDED_SETTING_KEYS.has(row.key.toLowerCase()))
    .map((row) => ({
      key: row.key,
      value: parseSettingValue(row.value),
    }));

  ensureBalanceRate(settings);
  return { settings };
}

export async function exportBackup(type: BackupExportType): Promise<BackupV2> {
  const now = Date.now();
  if (type === 'accounts') {
    return {
      version: BACKUP_VERSION,
      timestamp: now,
      type: 'accounts',
      accounts: await exportAccountsSection(),
    };
  }

  if (type === 'preferences') {
    return {
      version: BACKUP_VERSION,
      timestamp: now,
      type: 'preferences',
      preferences: await exportPreferencesSection(),
    };
  }

  return {
    version: BACKUP_VERSION,
    timestamp: now,
    accounts: await exportAccountsSection(),
    preferences: await exportPreferencesSection(),
  };
}

function coerceAccountsSection(input: unknown): AccountsBackupSection | null {
  if (!isRecord(input)) return null;

  const sites = Array.isArray(input.sites) ? input.sites as BackupSiteRow[] : null;
  const siteApiEndpoints = Array.isArray(input.siteApiEndpoints)
    ? input.siteApiEndpoints as SiteApiEndpointRow[]
    : undefined;
  const accounts = Array.isArray(input.accounts) ? input.accounts as BackupAccountRow[] : null;
  const accountTokens = Array.isArray(input.accountTokens) ? input.accountTokens as AccountTokenRow[] : null;
  const tokenRoutes = Array.isArray(input.tokenRoutes) ? input.tokenRoutes as TokenRouteRow[] : null;
  const routeChannels = Array.isArray(input.routeChannels) ? input.routeChannels as BackupRouteChannelRow[] : null;
  const routeGroupSources = Array.isArray(input.routeGroupSources)
    ? input.routeGroupSources as RouteGroupSourceRow[]
    : [];
  const siteDisabledModels = Array.isArray(input.siteDisabledModels)
    ? input.siteDisabledModels as BackupSiteDisabledModelRow[]
    : undefined;
  const manualModels = Array.isArray(input.manualModels)
    ? input.manualModels as BackupManualModelRow[]
    : undefined;
  const downstreamApiKeys = Array.isArray(input.downstreamApiKeys)
    ? input.downstreamApiKeys as BackupDownstreamApiKeyRow[]
    : undefined;

  if (!sites || !accounts || !accountTokens || !tokenRoutes || !routeChannels) return null;

  const extraSections = {
    identityOperations: Array.isArray(input.identityOperations) ? input.identityOperations as Array<typeof schema.resourceIdentityOperations.$inferSelect> : undefined,
    oauthRouteUnits: Array.isArray(input.oauthRouteUnits) ? input.oauthRouteUnits as Array<typeof schema.oauthRouteUnits.$inferSelect> : undefined,
    oauthRouteUnitMembers: Array.isArray(input.oauthRouteUnitMembers) ? input.oauthRouteUnitMembers as Array<typeof schema.oauthRouteUnitMembers.$inferSelect> : undefined,
  };
  return {
    ...extraSections,
    sites,
    siteApiEndpoints,
    accounts,
    accountTokens,
    tokenRoutes,
    routeChannels,
    routeGroupSources,
    siteDisabledModels,
    manualModels,
    downstreamApiKeys,
  };
}

function coercePreferencesSection(input: unknown): PreferencesBackupSection | null {
  if (!isRecord(input)) return null;
  const settingsRaw = input.settings;
  if (!Array.isArray(settingsRaw)) return null;

  const settings = settingsRaw
    .map((row) => {
      if (!isRecord(row) || typeof row.key !== 'string' || !('value' in row)) throw new Error('设置备份条目必须包含 key 和 value');
      const key = typeof row.key === 'string' ? row.key.trim() : '';
      if (!key) throw new Error('设置备份 key 不能为空');
      if (EXCLUDED_SETTING_KEYS.has(key.toLowerCase())) return null;
      return { key, value: row.value };
    })
    .filter((row): row is { key: string; value: unknown } => !!row);

  return { settings };
}

function detectAccountsSection(data: RawBackupData): AccountsBackupSection | null {
  const rootMatch = coerceAccountsSection(data);
  if (rootMatch) return rootMatch;

  if ('accounts' in data) {
    const nested = coerceAccountsSection(data.accounts);
    if (nested) return nested;
  }

  if (isRecord(data.data) && 'accounts' in data.data) {
    const legacyNested = coerceAccountsSection((data.data as Record<string, unknown>).accounts);
    if (legacyNested) return legacyNested;
  }

  const allApiHubV2 = buildAllApiHubV2AccountsSection(data);
  if (allApiHubV2) return allApiHubV2.section;

  const refFormat = buildAccountsSectionFromRefBackup(data);
  if (refFormat) return refFormat;

  return null;
}

function detectPreferencesSection(data: RawBackupData): PreferencesBackupSection | null {
  const rootMatch = coercePreferencesSection(data);
  if (rootMatch) return rootMatch;

  if ('preferences' in data) {
    const nested = coercePreferencesSection(data.preferences);
    if (nested) return nested;
    if (isRecord(data.preferences) && 'settings' in data.preferences) return null;
  }

  if (isRecord(data.data) && 'preferences' in data.data) {
    const legacyNested = coercePreferencesSection((data.data as Record<string, unknown>).preferences);
    if (legacyNested) return legacyNested;
  }

  const refFormat = buildPreferencesSectionFromRefBackup(data);
  if (refFormat) return refFormat;

  return null;
}

function detectImportMetadata(data: RawBackupData): {
  summary?: BackupImportResult['summary'];
  warnings?: string[];
} {
  const allApiHubV2 = buildAllApiHubV2AccountsSection(data);
  if (!allApiHubV2) return {};
  return {
    summary: allApiHubV2.summary,
    warnings: allApiHubV2.warnings.length > 0 ? allApiHubV2.warnings : undefined,
  };
}

async function importAccountsSection(section: AccountsBackupSection): Promise<void> {
  const shouldReplaceSiteDisabledModels = Array.isArray(section.siteDisabledModels);
  const shouldReplaceManualModels = Array.isArray(section.manualModels);
  const shouldReplaceDownstreamApiKeys = Array.isArray(section.downstreamApiKeys);

  const legacySites = await db.transaction(async (tx: typeof db) => {
    const currentAccounts: AccountRow[] = await tx.select().from(schema.accounts).all();
    const currentTokens: AccountTokenRow[] = await tx.select().from(schema.accountTokens).all();
    const currentSites = await readBackupSites(tx);
    const siteKeys = buildSiteIdentityKeys(currentSites, section.sites);
    const importedIndexes = buildRuntimeIdentityIndexesFromSection(section, siteKeys.incoming);
    const runtimeState = await collectCurrentRuntimeStateSnapshot(tx, siteKeys.current);
    const currentAccountById = new Map(currentAccounts.map((row) => [row.id, row]));
    const currentTokenById = new Map(currentTokens.map((row) => [row.id, row]));
    const currentSiteById = new Map(currentSites.map((row) => [row.id, row]));
    const importedSiteById = new Map(section.sites.map((row) => [row.id, row]));
    const importedAccountById = new Map(section.accounts.map((row) => [row.id, row]));
    const revisions = new Map(section.accounts.map((row) => {
      const current = currentAccountById.get(row.id);
      const revision = row.identityRevision ?? 1;
      if (!current) return [row.id, revision];
      const sourceSite = currentSiteById.get(current.siteId);
      const targetSite = importedSiteById.get(row.siteId);
      const columns = resolveImportedOauthColumns(row);
      const unchanged = current.siteId === row.siteId && sourceSite?.url === targetSite?.url && normalizePlatformAlias(sourceSite?.platform) === normalizePlatformAlias(targetSite?.platform)
        && current.accessToken === row.accessToken && current.apiToken === (row.apiToken ?? null)
        && current.extraConfig === (row.extraConfig ?? null) && current.oauthProvider === columns.oauthProvider
        && current.oauthAccountKey === columns.oauthAccountKey && current.oauthProjectId === columns.oauthProjectId
        && current.identityRevision === revision;
      return [row.id, unchanged ? revision : Math.max(current.identityRevision + 1, revision)];
    }));
    if (shouldReplaceDownstreamApiKeys) {
      await tx.delete(schema.downstreamApiKeys).run();
    }
    await tx.delete(schema.proxyLogs).run();
    await tx.delete(schema.routeChannels).run();
    await tx.delete(schema.oauthRouteUnitMembers).run();
    await tx.delete(schema.oauthRouteUnits).run();
    await tx.delete(schema.resourceIdentityOperations).run();
    await tx.delete(schema.routeGroupSources).run();
    await tx.delete(schema.tokenRoutes).run();
    await tx.delete(schema.tokenModelAvailability).run();
    await tx.delete(schema.modelAvailability).run();
    await tx.delete(schema.accountTokens).run();
    await tx.delete(schema.accounts).run();
    await tx.delete(schema.sites).run();

    for (const row of section.sites) {
      await tx.insert(schema.sites).values({
        id: row.id,
        name: row.name,
        url: row.url,
        externalCheckinUrl: row.externalCheckinUrl ?? null,
        checkinPreset: isCheckinPresetSetting(row.checkinPreset, row.platform) ? row.checkinPreset : 'auto',
        checkinDetection: null, // Imported account ids and sessions must be detected locally.
        platform: row.platform,
        proxyUrl: row.proxyUrl ?? null,
        useSystemProxy: row.useSystemProxy ?? false,
        customHeaders: row.customHeaders ?? null,
        preserveOriginalContent: row.preserveOriginalContent === true,
        customHeadersOverrideRequestHeaders: row.customHeadersOverrideRequestHeaders ?? false,
        status: row.status || 'active',
        isPinned: row.isPinned ?? false,
        sortOrder: row.sortOrder ?? 0,
        globalWeight: row.globalWeight ?? 1,
        maxConcurrency: row.maxConcurrency ?? 0,
        apiKey: row.apiKey,
        postRefreshProbeEnabled: row.postRefreshProbeEnabled ?? false,
        postRefreshProbeModel: row.postRefreshProbeModel ?? '',
        postRefreshProbeScope: (row.postRefreshProbeScope === 'all' ? 'all' : 'single') as 'single' | 'all',
        postRefreshProbeLatencyThresholdMs: row.postRefreshProbeLatencyThresholdMs ?? 0,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      }).run();
    }

    for (const row of section.siteApiEndpoints || []) {
      await tx.insert(schema.siteApiEndpoints).values({
        id: row.id,
        siteId: row.siteId,
        url: row.url,
        enabled: row.enabled ?? true,
        sortOrder: row.sortOrder ?? 0,
        cooldownUntil: row.cooldownUntil ?? null,
        lastSelectedAt: row.lastSelectedAt ?? null,
        lastFailedAt: row.lastFailedAt ?? null,
        lastFailureReason: row.lastFailureReason ?? null,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      }).run();
    }

    for (const row of section.accounts) {
      const oauthColumns = resolveImportedOauthColumns(row);
      const accountKey = importedIndexes.accountKeyById.get(row.id);
      const runtimeAccount = accountKey ? runtimeState.accountRuntimeByKey.get(accountKey) : undefined;
      await tx.insert(schema.accounts).values({
        id: row.id,
        siteId: row.siteId,
        identityRevision: revisions.get(row.id) ?? row.identityRevision ?? 1,
        username: row.username,
        accessToken: row.accessToken,
        apiToken: row.apiToken,
        oauthProvider: oauthColumns.oauthProvider,
        oauthAccountKey: oauthColumns.oauthAccountKey,
        oauthProjectId: oauthColumns.oauthProjectId,
        balance: row.balance,
        balanceUsed: runtimeAccount?.balanceUsed ?? row.balanceUsed,
        quota: row.quota,
        unitCost: row.unitCost,
        valueScore: row.valueScore,
        status: row.status,
        isPinned: row.isPinned ?? false,
        sortOrder: row.sortOrder ?? 0,
        checkinEnabled: row.checkinEnabled,
        lastCheckinAt: runtimeAccount?.lastCheckinAt ?? row.lastCheckinAt,
        lastBalanceRefresh: runtimeAccount?.lastBalanceRefresh ?? row.lastBalanceRefresh,
        extraConfig: row.extraConfig,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      }).run();
    }

    for (const row of section.accountTokens) {
      const accountIdentityRevision = row.identityStatus !== 'quarantined' && (row.accountIdentityRevision ?? 1) === (importedAccountById.get(row.accountId)?.identityRevision ?? 1)
        ? revisions.get(row.accountId) ?? row.accountIdentityRevision ?? 1 : row.accountIdentityRevision ?? 1;
      const current = currentTokenById.get(row.id);
      const unchanged = current && current.accountId === row.accountId && current.token === row.token
        && current.modelAllowlist === (row.modelAllowlist ?? null) && current.enabled === row.enabled && current.isDefault === row.isDefault
        && current.accountIdentityRevision === accountIdentityRevision && current.identityStatus === (row.identityStatus ?? 'active')
        && current.revision === (row.revision ?? 1);
      const revision = current && !unchanged ? Math.max(current.revision + 1, row.revision ?? 1) : row.revision ?? 1;
      await tx.insert(schema.accountTokens).values({
        id: row.id,
        accountId: row.accountId,
        name: row.name,
        token: row.token,
        tokenGroup: row.tokenGroup ?? null,
        modelAllowlist: row.modelAllowlist ?? null,
        revision,
        accountIdentityRevision,
        identityStatus: row.identityStatus ?? 'active',
        valueStatus: row.valueStatus ?? 'ready',
        // 外部备份不能赋予自动恢复资格。当前库中同一令牌未变时保留已有资格。
        source: unchanged && current.source === row.source ? current.source : externalAccountTokenSource(row.source),
        enabled: row.enabled,
        isDefault: row.isDefault,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      }).run();
    }

    for (const row of section.tokenRoutes) {
      await tx.insert(schema.tokenRoutes).values({
        id: row.id,
        modelPattern: row.modelPattern,
        displayName: row.displayName ?? null,
        displayIcon: row.displayIcon ?? null,
        modelMapping: row.modelMapping,
        routeMode: row.routeMode ?? 'pattern',
        decisionSnapshot: row.decisionSnapshot ?? null,
        decisionRefreshedAt: row.decisionRefreshedAt ?? null,
        routingStrategy: row.routingStrategy ?? 'weighted',
        routingConfig: row.routingConfig ?? null,
        enabled: row.enabled,
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      }).run();
    }

    for (const row of section.routeGroupSources) {
      await tx.insert(schema.routeGroupSources).values({
        id: row.id,
        groupRouteId: row.groupRouteId,
        sourceRouteId: row.sourceRouteId,
      }).run();
    }

    for (const row of section.oauthRouteUnits ?? []) await tx.insert(schema.oauthRouteUnits).values(row).run();
    for (const row of section.oauthRouteUnitMembers ?? []) await tx.insert(schema.oauthRouteUnitMembers).values(row).run();
    for (const row of section.identityOperations ?? []) await tx.insert(schema.resourceIdentityOperations).values(row).run();

    for (const row of section.routeChannels) {
      const channelKey = importedIndexes.channelKeyById.get(row.id);
      const runtimeChannel = channelKey ? runtimeState.routeChannelRuntimeByKey.get(channelKey) : undefined;
      await tx.insert(schema.routeChannels).values({
        id: row.id,
        routeId: row.routeId,
        accountId: row.accountId,
        tokenId: row.tokenId,
        oauthRouteUnitId: section.oauthRouteUnits ? row.oauthRouteUnitId ?? null : null,
        sortOrder: row.sortOrder ?? 0,
        sourceModel: row.sourceModel ?? null,
        priority: row.priority,
        weight: row.weight,
        enabled: row.enabled,
        manualOverride: row.manualOverride,
        successCount: runtimeChannel?.successCount ?? row.successCount,
        failCount: runtimeChannel?.failCount ?? row.failCount,
        totalLatencyMs: runtimeChannel?.totalLatencyMs ?? row.totalLatencyMs,
        totalCost: runtimeChannel?.totalCost ?? row.totalCost,
        lastUsedAt: runtimeChannel?.lastUsedAt ?? row.lastUsedAt,
        lastSelectedAt: runtimeChannel?.lastSelectedAt ?? row.lastSelectedAt ?? null,
        lastFailAt: runtimeChannel?.lastFailAt ?? row.lastFailAt,
        consecutiveFailCount: runtimeChannel?.consecutiveFailCount ?? row.consecutiveFailCount ?? 0,
        cooldownLevel: runtimeChannel?.cooldownLevel ?? row.cooldownLevel ?? 0,
        cooldownUntil: runtimeChannel?.cooldownUntil ?? row.cooldownUntil,
      }).run();
    }

    if (shouldReplaceSiteDisabledModels) {
      for (const row of section.siteDisabledModels || []) {
        await tx.insert(schema.siteDisabledModels).values({
          siteId: row.siteId,
          modelName: row.modelName,
        }).run();
      }
    }

    const importedManualModelKeys = new Set<string>();
    if (shouldReplaceManualModels) {
      const checkedAt = new Date().toISOString();
      for (const row of section.manualModels || []) {
        const accountKey = importedIndexes.accountKeyById.get(row.accountId);
        if (accountKey) {
          importedManualModelKeys.add(buildModelAvailabilityIdentityKey(accountKey, row.modelName));
        }
        await tx.insert(schema.modelAvailability).values({
          accountId: row.accountId,
          modelName: row.modelName,
          available: true,
          isManual: true,
          latencyMs: null,
          checkedAt,
        }).run();
      }
    }

    for (const row of runtimeState.nonManualAvailability) {
      if (!row.accountKey) continue;
      const accountId = importedIndexes.accountIdByKey.get(row.accountKey);
      if (!accountId) continue;
      const modelKey = buildModelAvailabilityIdentityKey(row.accountKey, row.modelName);
      if (importedManualModelKeys.has(modelKey)) continue;

      await tx.insert(schema.modelAvailability).values({
        accountId,
        modelName: row.modelName,
        available: row.available,
        isManual: false,
        latencyMs: row.latencyMs ?? null,
        checkedAt: row.checkedAt,
      }).run();
    }

    for (const row of runtimeState.tokenAvailability) {
      if (!row.tokenKey) continue;
      const tokenId = importedIndexes.tokenIdByKey.get(row.tokenKey);
      if (!tokenId) continue;

      await tx.insert(schema.tokenModelAvailability).values({
        tokenId,
        modelName: row.modelName,
        available: row.available,
        latencyMs: row.latencyMs ?? null,
        checkedAt: row.checkedAt,
      }).run();
    }

    for (const row of runtimeState.siteAnnouncements) {
      if (!row.siteKey) continue;
      const siteId = importedIndexes.siteIdByKey.get(row.siteKey);
      if (!siteId) continue;

      await tx.insert(schema.siteAnnouncements).values({
        siteId,
        platform: row.platform,
        sourceKey: row.sourceKey,
        title: row.title,
        content: row.content,
        level: row.level,
        sourceUrl: row.sourceUrl ?? null,
        startsAt: row.startsAt ?? null,
        endsAt: row.endsAt ?? null,
        upstreamCreatedAt: row.upstreamCreatedAt ?? null,
        upstreamUpdatedAt: row.upstreamUpdatedAt ?? null,
        firstSeenAt: row.firstSeenAt ?? null,
        lastSeenAt: row.lastSeenAt ?? null,
        readAt: row.readAt ?? null,
        dismissedAt: row.dismissedAt ?? null,
        rawPayload: row.rawPayload ?? null,
      }).run();
    }

    const downstreamApiKeyIdByKey = shouldReplaceDownstreamApiKeys
      ? new Map<string, number>()
      : new Map(runtimeState.downstreamApiKeyIdByKey);
    if (shouldReplaceDownstreamApiKeys) {
      for (const row of section.downstreamApiKeys || []) {
        const normalizedKey = asString(row.key);
        if (!normalizedKey) continue;
        const runtimeDownstream = runtimeState.downstreamApiKeyRuntimeByKey.get(normalizedKey);
        // 本地任务和文件按密钥 ID 记录归属。仅相同密钥沿用本机 ID，忽略备份中的 ID。
        const existingId = runtimeState.downstreamApiKeyIdByKey.get(normalizedKey);
        const insertedKey = await tx.insert(schema.downstreamApiKeys).values({
          id: existingId,
          name: row.name,
          key: normalizedKey,
          description: row.description ?? null,
          groupName: row.groupName ?? null,
          tags: row.tags ?? null,
          enabled: row.enabled ?? true,
          expiresAt: row.expiresAt ?? null,
          maxCost: row.maxCost ?? null,
          usedCost: runtimeDownstream?.usedCost ?? row.usedCost ?? 0,
          maxRequests: row.maxRequests ?? null,
          usedRequests: runtimeDownstream?.usedRequests ?? row.usedRequests ?? 0,
          supportedModels: row.supportedModels ?? null,
          allowedRouteIds: row.allowedRouteIds ?? null,
          siteWeightMultipliers: row.siteWeightMultipliers ?? null,
          excludedSiteIds: row.excludedSiteIds ?? null,
          excludedCredentialRefs: row.excludedCredentialRefs ?? null,
          lastUsedAt: runtimeDownstream?.lastUsedAt ?? row.lastUsedAt ?? null,
        }).run();
        const downstreamApiKeyId = existingId ?? requireInsertedRowId(
          insertedKey,
          `导入下游密钥失败：${maskSecret(normalizedKey, 2)}`,
        );
        downstreamApiKeyIdByKey.set(normalizedKey, downstreamApiKeyId);
      }
    }

    for (const row of runtimeState.proxyLogs) {
      const accountId = row.accountKey ? (importedIndexes.accountIdByKey.get(row.accountKey) ?? null) : null;
      const routeId = row.routeKey ? (importedIndexes.routeIdByKey.get(row.routeKey) ?? null) : null;
      const channelId = row.channelKey ? (importedIndexes.channelIdByKey.get(row.channelKey) ?? null) : null;
      const downstreamApiKeyId = row.downstreamApiKeyKey
        ? (downstreamApiKeyIdByKey.get(row.downstreamApiKeyKey) ?? null)
        : null;

      await tx.insert(schema.proxyLogs).values({
        id: row.id,
        routeId,
        channelId,
        accountId,
        downstreamApiKeyId,
        modelRequested: row.modelRequested ?? null,
        accessTypeSnapshot: row.accessTypeSnapshot ?? null,
        terminationReason: row.terminationReason ?? null,
        sourceSnapshot: row.sourceSnapshot ?? null,
        isStream: row.isStream ?? null,
        firstByteLatencyMs: row.firstByteLatencyMs ?? null,
        modelActual: row.modelActual ?? null,
        status: row.status ?? null,
        httpStatus: row.httpStatus ?? null,
        latencyMs: row.latencyMs ?? null,
        promptTokens: row.promptTokens ?? null,
        completionTokens: row.completionTokens ?? null,
        totalTokens: row.totalTokens ?? null,
        estimatedCost: row.estimatedCost ?? null,
        billingDetails: row.billingDetails ?? null,
        clientFamily: row.clientFamily ?? null,
        clientAppId: row.clientAppId ?? null,
        clientAppName: row.clientAppName ?? null,
        clientConfidence: row.clientConfidence ?? null,
        errorMessage: row.errorMessage ?? null,
        retryCount: row.retryCount ?? 0,
        createdAt: row.createdAt,
      }).run();
    }

    for (const row of runtimeState.checkinLogs) {
      // 已解除关联的日志不会被删除账号的操作级联清除，保留原行即可。
      if (row.accountId == null) continue;
      const accountId = row.accountKey ? importedIndexes.accountIdByKey.get(row.accountKey) : undefined;
      if (!accountId) continue;

      await tx.insert(schema.checkinLogs).values({
        id: row.id,
        accountId,
        status: row.status,
        message: row.message ?? null,
        reward: row.reward ?? null,
        identitySnapshot: row.identitySnapshot ?? null,
        presetId: row.presetId,
        rewardKind: row.rewardKind,
        verificationState: row.verificationState,
        createdAt: row.createdAt,
      }).run();
    }
    if (runtimeDbDialect === 'postgres') {
      await advanceRestoredPostgresSequences([
        schema.sites, schema.siteApiEndpoints, schema.accounts, schema.accountTokens, schema.tokenRoutes,
        schema.routeGroupSources, schema.oauthRouteUnits, schema.oauthRouteUnitMembers,
        schema.routeChannels, schema.proxyLogs, schema.checkinLogs,
      ], externalSqlExecutor(tx));
    }
    return convertSitePlatformAliases(tx, section.sites);
  });
  setLegacyPayloadSites(legacySites);
  invalidateSiteCaches();
  clearModelContextLengthCache();
}

export class BackupImportError extends Error {
  constructor(message: string, readonly statusCode: number, readonly result: BackupImportResult) { super(message); }
}

export async function importBackup(data: RawBackupData): Promise<BackupImportResult> {
  const state: BackupImportResult = {
    success: false, outcome: 'failed', allImported: false, committedSections: [],
    sections: { accounts: false, preferences: false }, sectionResults: { accounts: 'notRequested', preferences: 'notRequested' },
    appliedSettings: [], application: { state: 'applied', appliedFields: [], pendingFields: [], restartRequired: false }, message: '',
  };
  const prepared = (() => {
    try {
      if (!isRecord(data) || !('timestamp' in data) || data.timestamp == null) throw new Error('导入数据格式错误：必须为包含 timestamp 的 JSON 对象');
      if (data.version === 1) throw new Error('不支持演示工作区格式，请使用正式配置备份');
      const accounts = detectAccountsSection(data);
      const preferences = detectPreferencesSection(data);
      const accountsRequested = data.type === 'accounts' || !!accounts || (data.type !== 'preferences' && 'accounts' in data);
      const preferencesRequested = data.type === 'preferences' || !!preferences || (data.type !== 'accounts' && 'preferences' in data);
      state.sectionResults = { accounts: accountsRequested ? 'notStarted' : 'notRequested', preferences: preferencesRequested ? 'notStarted' : 'notRequested' };
      if (!accountsRequested && !preferencesRequested) throw new Error('导入数据中没有可识别的账号或设置数据');
      if (accountsRequested && !accounts) throw new Error('导入数据格式错误：账号数据结构不正确');
      if (preferencesRequested && !preferences) throw new Error('导入数据格式错误：设置数据结构不正确');
      if (accounts) validateBackupAccountsSection(accounts);
      if (preferences) {
        ensureBalanceRate(preferences.settings);
        prepareImportedRuntimeSettings(preferences.settings);
        const webdav = preferences.settings.find((row) => row.key === BACKUP_WEBDAV_CONFIG_SETTING_KEY);
        if (webdav) validateBackupWebdavConfig(normalizeBackupWebdavConfig(webdav.value));
      }
      Object.assign(state, detectImportMetadata(data));
      return { accounts, preferences };
    } catch (error) {
      state.message = error instanceof Error ? error.message : '备份校验失败';
      throw new BackupImportError(state.message, 400, state);
    }
  })();
  try {
    for (const section of ['accounts', 'preferences'] as const) {
      if (state.sectionResults[section] === 'notRequested') continue;
      try {
        if (section === 'accounts' && prepared.accounts) {
          await importAccountsSection(prepared.accounts);
          if (!prepared.accounts.oauthRouteUnits && prepared.accounts.routeChannels.some((row) => row.oauthRouteUnitId != null)) {
            (state.warnings ??= []).push({ code: 'recreateOauthRouteUnits' });
          }
        }
        if (section === 'preferences' && prepared.preferences) {
          const committed = await commitImportedRuntimeSettings(prepared.preferences.settings);
          state.appliedSettings = committed.appliedSettings;
          state.application = committed.application;
        }
        state.sections[section] = true;
        state.sectionResults[section] = 'committed';
        state.committedSections.push(section);
      } catch {
        state.sectionResults[section] = 'failed';
        state.outcome = state.committedSections.length > 0 ? 'partial' : 'failed';
        state.message = `${section === 'accounts' ? '账号' : '设置'}段导入失败，已提交段：${state.committedSections.join('、') || '无'}`;
        throw new BackupImportError(state.message, 500, state);
      }
    }
  } finally {
    // 备份里没有模型列表，连接恢复后要重新读取才能调用。设置段失败时，已恢复的连接同样需要。
    if (state.sections.accounts) {
      try {
        const { task, reused } = routeRefreshWorkflow.queueModelRefreshAndRouteRebuild();
        state.routeRefresh = { taskId: task.id, reused };
      } catch {
        // 入队失败不能覆盖已经提交的段或设置段的原始错误。
        state.routeRefresh = null;
        state.application.state = 'pending';
        state.application.pendingFields.push('routeRefresh');
      }
    }
  }
  if (state.appliedSettings.some((row) => row.key === BACKUP_WEBDAV_CONFIG_SETTING_KEY)) {
    try { await reloadBackupWebdavScheduler(); } catch { state.application.state = 'pending'; state.application.pendingFields.push(BACKUP_WEBDAV_CONFIG_SETTING_KEY); state.application.restartRequired = true; }
  }
  state.allImported = true;
  state.success = state.application.state === 'applied';
  state.outcome = state.success ? 'complete' : 'partial';
  state.message = state.success ? '导入完成' : '配置已导入，部分运行设置待生效；请重试应用或重启服务';
  return state;
}

function webdavView(config: BackupWebdavConfig, state: BackupWebdavState) {
  return {
    success: true,
    config: toBackupWebdavConfigView(config),
    state: { ...state, schedulePending: config.enabled && config.autoSyncEnabled && !backupWebdavTask },
  };
}

export async function getBackupWebdavConfig() {
  const [config, state] = await Promise.all([loadBackupWebdavConfig(), loadBackupWebdavState()]);
  return webdavView(config, state);
}

export async function saveBackupWebdavConfig(input: Partial<BackupWebdavConfig> & { password?: string; clearPassword?: boolean }) {
  const [existing, state] = await Promise.all([loadBackupWebdavConfig(), loadBackupWebdavState()]);
  const next: BackupWebdavConfig = {
    enabled: input.enabled !== undefined ? input.enabled === true : existing.enabled,
    fileUrl: input.fileUrl !== undefined ? asString(input.fileUrl) : existing.fileUrl,
    username: input.username !== undefined ? asString(input.username) : existing.username,
    password: input.clearPassword
      ? ''
      : (input.password ?? existing.password),
    exportType: isValidBackupExportType(input.exportType) ? input.exportType : existing.exportType,
    autoSyncEnabled: input.autoSyncEnabled !== undefined ? input.autoSyncEnabled === true : existing.autoSyncEnabled,
    autoSyncCron: typeof input.autoSyncCron === 'string' && input.autoSyncCron.trim()
      ? input.autoSyncCron.trim()
      : existing.autoSyncCron,
  };

  if (!next.enabled) {
    next.autoSyncEnabled = false;
  }
  validateBackupWebdavConfig(next);

  await upsertSetting(BACKUP_WEBDAV_CONFIG_SETTING_KEY, next);
  // 写入已提交。直接应用刚保存的配置，调度失败时保留回执，后续读取也显示待生效。
  stopBackupWebdavScheduler();
  try { startBackupWebdavScheduler(next); }
  catch { console.warn('[backup/webdav] 定时上传设置已保存，尚未生效'); }
  return webdavView(next, state);
}

type WebdavTarget = Pick<BackupWebdavConfig, 'fileUrl' | 'username' | 'exportType'>;

async function webdavForTransfer(expected?: WebdavTarget) {
  const config = await loadBackupWebdavConfig();
  // 手动操作只核对页面看到的目标。实际请求始终使用同一次读取的配置，定时上传没有页面快照。
  if (expected && (!config.enabled || config.fileUrl !== expected.fileUrl
    || config.username !== expected.username || config.exportType !== expected.exportType)) {
    throw new AdminOperationError('CONFLICT', 'WebDAV 配置已变更，请刷新页面后重新确认');
  }
  validateBackupWebdavConfig(config);
  if (!config.enabled) {
    throw new Error('WebDAV 备份未启用');
  }
  if (!config.fileUrl) {
    throw new Error('WebDAV 文件地址不能为空');
  }

  return config;
}

export async function exportBackupToWebdav(expected?: WebdavTarget) {
  const config = await webdavForTransfer(expected);
  const { exportType } = config;
  const payload = await exportBackup(exportType);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  const authHeader = resolveBackupWebdavAuthHeader(config);
  if (authHeader) headers.Authorization = authHeader;

  try {
    const response = await fetchBackupWebdav(config.fileUrl, {
      method: 'PUT',
      headers,
      body: JSON.stringify(payload, null, 2),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new WebdavRequestError(`WebDAV 导出失败：HTTP ${response.status}`);
    }

    await response.body?.cancel().catch(() => {});
    const syncedAt = new Date().toISOString();
    // 远端已确认 PUT。只报告本地同步状态是否写入，不能再上传一次。
    let stateSaved = true;
    try { await writeBackupWebdavState({ lastSyncAt: syncedAt, lastError: null }); }
    catch { stateSaved = false; }
    return {
      success: true,
      stateSaved,
      fileUrl: config.fileUrl,
      exportType,
      syncedAt,
      lastSyncAt: syncedAt,
      lastError: null,
    };
  } catch (error: any) {
    const previousState = await loadBackupWebdavState();
    await writeBackupWebdavState({
      lastSyncAt: previousState.lastSyncAt,
      lastError: error instanceof WebdavRequestError ? error.message : 'WebDAV 导出失败',
    });
    throw error;
  }
}

export async function importBackupFromWebdav(expected: WebdavTarget) {
  const config = await webdavForTransfer(expected);

  const headers: Record<string, string> = {};
  const authHeader = resolveBackupWebdavAuthHeader(config);
  if (authHeader) headers.Authorization = authHeader;

  try {
    const response = await fetchBackupWebdav(config.fileUrl, {
      method: 'GET',
      headers,
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new WebdavRequestError(`WebDAV 导入失败：HTTP ${response.status}`);
    }

    const raw = await response.text();
    let parsed: RawBackupData;
    try { parsed = JSON.parse(raw) as RawBackupData; }
    catch { throw new WebdavRequestError('备份校验失败'); }
    const result = await importBackup(parsed);
    const syncedAt = new Date().toISOString();
    try { await writeBackupWebdavState({ lastSyncAt: syncedAt, lastError: null }); }
    catch { (result.warnings ??= []).push({ code: 'webdavSyncTimeNotSaved' }); }

    return {
      fileUrl: config.fileUrl,
      syncedAt,
      lastSyncAt: syncedAt,
      lastError: null,
      ...result,
    };
  } catch (error) {
    try {
      const previousState = await loadBackupWebdavState();
      await writeBackupWebdavState({ lastSyncAt: previousState.lastSyncAt, lastError: error instanceof WebdavRequestError ? error.message : 'WebDAV 导入失败' });
    } catch { /* 不覆盖导入服务的已提交结果。 */ }
    throw error;
  }
}

export function reloadBackupWebdavScheduler() {
  // 与保存共用写入队列，避免并发重载同时启动两个计划或重新应用旧配置。
  return serializeRuntimeSettingsWrite(async () => {
    stopBackupWebdavScheduler();
    startBackupWebdavScheduler(await loadBackupWebdavConfig());
  });
}

function startBackupWebdavScheduler(config: BackupWebdavConfig) {
  if (!config.enabled || !config.autoSyncEnabled) return;

  try {
    validateBackupWebdavConfig(config);
  } catch (error: any) {
    console.warn(`[backup/webdav] invalid config: ${errorMessage(error, 'unknown error')}`);
    return;
  }

  backupWebdavTask = cron.schedule(config.autoSyncCron, () => {
    void exportBackupToWebdav().catch((error) => {
      console.warn('[backup/webdav] auto sync failed', error instanceof WebdavRequestError ? error.message : 'WebDAV 导出失败');
    });
  });
}

export function __resetBackupWebdavSchedulerForTests() {
  stopBackupWebdavScheduler();
}
