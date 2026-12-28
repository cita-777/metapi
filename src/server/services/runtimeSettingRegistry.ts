import { routingPresetSchema } from '../../shared/routeDefaults.js';
import { BALANCE_CNY_PER_USD } from '../../shared/officialBalance.js';
import { protocolRoutingModes } from '../../shared/tokenRouteContract.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { configUrlText } from '../contracts/sharedPayloadSchemas.js';
import cron from 'node-cron';
import { z } from 'zod';
import { config, normalizeTokenRouterFailureCooldownMaxSec } from '../config.js';
import { parsePayloadRulesConfigInput } from './payloadRules.js';
import { normalizeSiteProxyUrl } from './siteProxy.js';
import { findInvalidIpAllowlistEntries, isIpAllowed } from '../middleware/auth.js';
import { normalizeLogCleanupRetentionDays } from '../shared/logCleanupRetentionDays.js';
import { maskSecret } from '../shared/values.js';
import { getResolvedTimeZone } from './localTimeService.js';

type Config = typeof config;
export type RuntimeEffect = 'checkin' | 'balance' | 'cleanup' | 'proxy' | 'probe' | 'routes';
export type RuntimeSettingChange = { label: string; field: string; key: string; value: unknown; effect?: RuntimeEffect; apply(): void };
type SettingSource = 'request' | 'backup' | 'stored';
type SettingDefinition = { field: keyof Config; key: string; secret: boolean; read(): unknown; parse(input: unknown, source: SettingSource): RuntimeSettingChange };

const text = z.string().trim();
const legacyToken = z.string().min(1);
const telegramBase = (value: string) => stripTrailingSlashes(value) || 'https://api.telegram.org';
const flag = z.boolean();
const integer = (min: number, max = Number.MAX_SAFE_INTEGER) => z.number().finite().min(min).max(max).transform(Math.trunc);
const cronExpression = text.refine((value) => cron.validate(value), 'Cron 表达式无效');
const stringList = z.union([z.array(z.string()), z.string()]).transform((value) => {
  if (typeof value !== 'string') return [...new Set(value.map((item) => item.trim()).filter(Boolean))];
  try {
    const decoded: unknown = JSON.parse(value);
    if (Array.isArray(decoded) && decoded.every((item) => typeof item === 'string')) return [...new Set(decoded.map((item: string) => item.trim()).filter(Boolean))];
  } catch { /* 兼容旧的逗号分隔列表。 */ }
  return [...new Set(value.split(/\r?\n|,/).map((item) => item.trim()).filter(Boolean))];
});

const labels: Partial<Record<keyof Config, string>> = {
  balanceCnyPerUsd: '每 1 美元兑换人民币',
  protocolRoutingMode: '协议选路',
  proxyToken: '代理访问 Token', checkinCron: '签到 Cron', payloadRules: 'Payload 规则', webhookEnabled: 'Webhook 开关',
  telegramUseSystemProxy: 'Telegram 使用系统代理', logCleanupCron: '日志清理 Cron', logCleanupRetentionDays: '日志清理保留天数',
};

function define<K extends keyof Config>(
  field: K,
  schema: z.ZodType<Config[K]>,
  options: { key?: string; secret?: boolean; effect?: RuntimeEffect; storedSchema?: z.ZodType<Config[K]>; backupSchema?: z.ZodType<Config[K]> } = {},
): SettingDefinition {
  const key = options.key ?? field.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
  return {
    field, key, secret: options.secret === true, read: () => config[field],
    parse(input, source) {
      const override = source === 'stored' ? options.storedSchema : source === 'backup' ? options.backupSchema : undefined;
      const result = (override ?? schema).safeParse(input);
      if (!result.success) throw new RuntimeSettingsValidationError(field === 'payloadRules' ? result.error.issues[0]?.message || 'Payload 规则无效' : `${labels[field] ?? field}: ${result.error.issues[0]?.message || '格式无效'}`);
      const value = result.data;
      return { label: labels[field] ?? field, field, key, value, effect: options.effect, apply: () => { config[field] = value; } };
    },
  };
}

const definitions: SettingDefinition[] = [
  define('workspaceName', text.min(1).max(80)),
  define('checkinEnabled', flag, { effect: 'checkin' }),
  define('defaultRoutePreset', routingPresetSchema),
  define('notifyEnabled', flag), define('notifyErrors', flag), define('notifyBalance', flag),
  define('notifyBalanceThresholdUsd', z.number().finite().min(0)),
  define('proxyRequestTimeoutSec', z.number().int().refine((value) => value === 0 || (value >= 5 && value <= 600), '应为 0 或 5–600 秒')),
  define('proxyMaxChannelAttempts', z.number().int().min(1)),
  define('proxyGlobalConcurrencyLimit', z.number().int().min(0).max(1000)),
  // 旧版可从环境变量或恢复出厂设置保存任意非空代理密钥。
  define('proxyToken', text.min(6).startsWith('sk-'), { secret: true, storedSchema: legacyToken, backupSchema: legacyToken }),
  define('systemProxyUrl', text.transform((value, ctx) => {
    if (!value) return '';
    const normalized = normalizeSiteProxyUrl(value);
    if (normalized) return normalized;
    ctx.addIssue({ code: 'custom', message: '系统代理地址无效，请填写合法的 http(s)/socks 代理 URL' });
    return z.NEVER;
  }), { effect: 'proxy' }),
  define('payloadRules', z.unknown().transform((value, ctx) => {
    const parsed = parsePayloadRulesConfigInput(value);
    if (parsed.success) return parsed.normalized;
    ctx.addIssue({ code: 'custom', message: parsed.message });
    return z.NEVER;
  })),
  define('modelAvailabilityProbeEnabled', flag, { effect: 'probe' }),
  define('codexUpstreamWebsocketEnabled', flag), define('responsesCompactFallbackToResponsesEnabled', flag),
  define('protocolRoutingMode', z.enum(protocolRoutingModes)),
  define('disableCrossProtocolFallback', flag),
  define('proxySessionChannelConcurrencyLimit', integer(0)), define('proxySessionChannelQueueWaitMs', integer(0)),
  define('proxyDebugTraceEnabled', flag), define('proxyDebugCaptureHeaders', flag), define('proxyDebugCaptureBodies', flag), define('proxyDebugCaptureStreamChunks', flag),
  define('proxyDebugTargetSessionId', text), define('proxyDebugTargetClientKind', text), define('proxyDebugTargetModel', text),
  define('proxyDebugRetentionHours', integer(1)), define('proxyDebugMaxBodyBytes', integer(1024)),
  define('checkinCron', cronExpression, { effect: 'checkin' }),
  define('checkinScheduleMode', z.enum(['cron', 'interval']), { effect: 'checkin' }),
  define('checkinIntervalHours', integer(1, 24), { effect: 'checkin' }),
  define('balanceCnyPerUsd', z.number().finite().min(BALANCE_CNY_PER_USD.min).max(BALANCE_CNY_PER_USD.max)),
  define('balanceRefreshCron', cronExpression, { effect: 'balance' }),
  define('logCleanupCron', cronExpression, { effect: 'cleanup' }),
  define('logCleanupUsageLogsEnabled', flag, { effect: 'cleanup' }), define('logCleanupProgramLogsEnabled', flag, { effect: 'cleanup' }),
  define('logCleanupRetentionDays', z.number().finite().min(1).transform((value) => normalizeLogCleanupRetentionDays(value)), { effect: 'cleanup' }),
  define('webhookUrl', configUrlText, { storedSchema: text }), define('barkUrl', configUrlText, { storedSchema: text }),
  define('webhookEnabled', flag), define('barkEnabled', flag),
  define('serverChanEnabled', flag, { key: 'serverchan_enabled' }), define('serverChanKey', text, { key: 'serverchan_key', secret: true }),
  define('telegramEnabled', flag),
  define('telegramApiBaseUrl', configUrlText.transform(telegramBase), { storedSchema: text.transform(telegramBase) }),
  define('telegramBotToken', text, { secret: true }), define('telegramChatId', text), define('telegramUseSystemProxy', flag),
  define('telegramMessageThreadId', text.refine((value) => !value || /^[1-9]\d*$/.test(value), 'Telegram Topic ID 格式无效，需要正整数')),
  define('smtpEnabled', flag), define('smtpHost', text), define('smtpPort', integer(1, 65535)), define('smtpSecure', flag),
  define('smtpUser', text), define('smtpPass', z.string(), { secret: true }), define('smtpFrom', text), define('smtpTo', text),
  define('notifyCooldownSec', integer(0)),
  define('adminIpAllowlist', stringList.superRefine((value, ctx) => { const invalid = findInvalidIpAllowlistEntries(value); if (invalid.length > 0) ctx.addIssue({ code: 'custom', message: `IP 白名单包含无效条目：${invalid.join(', ')}` }); })),
  define('routingFallbackUnitCost', z.number().finite().positive().transform((value) => Math.max(1e-6, value))),
  define('proxyFirstByteTimeoutSec', integer(0)),
  define('tokenRouterFailureCooldownMaxSec', z.number().finite().positive().transform((value) => normalizeTokenRouterFailureCooldownMaxSec(value) ?? 1)),
  define('routingWeights', z.object({ baseWeightFactor: z.number().finite().min(0).optional(), valueScoreFactor: z.number().finite().min(0).optional(), costWeight: z.number().finite().min(0).optional(), balanceWeight: z.number().finite().min(0).optional(), usageWeight: z.number().finite().min(0).optional() }).strict().transform((value) => ({ ...config.routingWeights, ...value }))),
  define('proxyErrorKeywords', stringList), define('proxyEmptyContentFailEnabled', flag),
  define('globalBlockedBrands', stringList, { effect: 'routes' }), define('globalAllowedModels', stringList, { effect: 'routes' }),
];
const byField = new Map(definitions.map((entry) => [entry.field as string, entry]));
const byKey = new Map(definitions.map((entry) => [entry.key, entry]));

export class RuntimeSettingsValidationError extends Error { readonly statusCode = 400; }

function httpUrl(value: unknown) {
  if (typeof value !== 'string') return false;
  try { return ['http:', 'https:'].includes(new URL(value).protocol); } catch { return false; }
}

function validateGroups(changes: RuntimeSettingChange[], currentAdminIp?: string) {
  const next: Record<string, unknown> = Object.fromEntries(definitions.map((entry) => [entry.field, entry.read()]));
  for (const change of changes) next[change.field] = change.value;
  const touched = (prefix: string) => changes.some((change) => change.field.startsWith(prefix));
  for (const channel of ['webhook', 'bark']) {
    if (touched(channel) && next[`${channel}Enabled`] && !httpUrl(next[`${channel}Url`])) throw new RuntimeSettingsValidationError(`${channel === 'bark' ? 'Bark' : 'Webhook'} URL 无效，请填写 http/https 地址`);
  }
  if (touched('telegram') && !httpUrl(next.telegramApiBaseUrl)) throw new RuntimeSettingsValidationError('Telegram API Base URL 无效，请填写 http/https 地址');
  if (touched('telegram') && next.telegramEnabled && !String(next.telegramBotToken).includes(':')) throw new RuntimeSettingsValidationError('启用 Telegram 时需要有效的 Telegram Bot Token');
  if (touched('telegram') && next.telegramEnabled && !next.telegramChatId) throw new RuntimeSettingsValidationError('启用 Telegram 时需要 Telegram Chat ID');
  if (touched('serverChan') && next.serverChanEnabled && !next.serverChanKey) throw new RuntimeSettingsValidationError('启用 Server 酱时需要 SendKey');
  if (touched('smtp') && next.smtpEnabled && (!next.smtpHost || !next.smtpFrom || !next.smtpTo)) throw new RuntimeSettingsValidationError('启用 SMTP 时需要主机、发件人和收件人');
  const allowlist = changes.find((change) => change.field === 'adminIpAllowlist')?.value;
  if (currentAdminIp !== undefined && Array.isArray(allowlist) && allowlist.length > 0 && !isIpAllowed(currentAdminIp, allowlist)) throw new RuntimeSettingsValidationError(`当前请求 IP（${currentAdminIp || 'unknown'}）不在新白名单中`);
}

export function prepareRuntimeSettings(input: unknown, options: { currentAdminIp?: string; imported?: boolean } = {}): RuntimeSettingChange[] {
  const parsed = z.record(z.string(), z.unknown()).safeParse(input);
  if (!parsed.success) throw new RuntimeSettingsValidationError('设置需要 JSON 对象');
  const parsedClear = z.array(z.string()).optional().safeParse(parsed.data.clearSecrets);
  if (!parsedClear.success) throw new RuntimeSettingsValidationError('clearSecrets 需要字符串数组');
  const clearSecrets = parsedClear.data ?? [];
  const changes: RuntimeSettingChange[] = [];
  for (const [field, value] of Object.entries(parsed.data)) {
    if (field === 'clearSecrets' || value === undefined) continue;
    const entry = byField.get(field);
    if (!entry) throw new RuntimeSettingsValidationError(`未知设置字段：${field}`);
    if (entry.secret && value === '' && !options.imported && !clearSecrets.includes(field)) continue;
    changes.push(entry.parse(value, options.imported ? 'backup' : 'request'));
  }
  for (const field of clearSecrets) {
    const entry = byField.get(field);
    if (!entry?.secret || field === 'proxyToken') throw new RuntimeSettingsValidationError(`不能清除该字段：${field}`);
    if (!changes.some((change) => change.field === field)) changes.push(entry.parse('', 'request'));
  }
  validateGroups(changes, options.currentAdminIp);
  return changes;
}

export function prepareImportedRuntimeSettings(rows: Array<{ key: string; value: unknown }>) {
  const fields = Object.fromEntries(rows.flatMap((row) => {
    const entry = byKey.get(row.key);
    return entry ? [[entry.field, row.value]] : [];
  }));
  return prepareRuntimeSettings(fields, { imported: true });
}

export function hydrateRegisteredRuntimeSettings(settings: Map<string, string>) {
  for (const [key, raw] of settings) {
    const entry = byKey.get(key);
    if (!entry) continue;
    try { entry.parse(JSON.parse(raw), 'stored').apply(); } catch { /* 无效的旧值保留环境默认值。 */ }
  }
}

export function getRuntimeSettingsView(currentAdminIp = '') {
  const values = Object.fromEntries(definitions.map((entry) => [entry.secret ? `${entry.field}Masked` : entry.field, entry.secret ? maskSecret(String(entry.read())) : entry.read()]));
  return { ...values, currentAdminIp, serverTimeZone: getResolvedTimeZone() };
}

export function getPersistedRuntimeSettingsView(rows: Array<{key:string;value:string|null}>) {
  return Object.fromEntries(rows.flatMap((row) => {
    const entry = byKey.get(row.key);
    if (!entry || row.value === null) return [];
    try {
      const value = entry.parse(JSON.parse(row.value), 'stored').value;
      return [[entry.secret ? `${entry.field}Masked` : entry.field, entry.secret ? maskSecret(String(value)) : value]];
    } catch { return []; }
  }));
}
