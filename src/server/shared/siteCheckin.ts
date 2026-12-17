import { z } from 'zod';

export type CheckinRule =
  | { path: string; op: 'eq' | 'ne' | 'exists' | 'gte'; value?: string | number | boolean | null }
  | { all: CheckinRule[] }
  | { any: CheckinRule[] };

const forbiddenSegments = new Set(['__proto__', 'prototype', 'constructor']);
const fieldPath = z.string().max(160).refine((value) => value.split('.').every((part) => /^[a-zA-Z_][\w-]*$/.test(part) && !forbiddenSegments.has(part)), 'Invalid response field path');
const scalar = z.union([z.string().max(300), z.number().finite(), z.boolean(), z.null()]);
const ruleSchema: z.ZodType<CheckinRule> = z.lazy(() => z.union([
  z.object({ path: fieldPath, op: z.enum(['eq', 'ne', 'exists', 'gte']), value: scalar.optional() }).strict().refine((rule) => rule.op === 'exists' || rule.value !== undefined, 'Rule value is required'),
  z.object({ all: z.array(ruleSchema).min(1).max(12) }).strict(),
  z.object({ any: z.array(ruleSchema).min(1).max(12) }).strict(),
]));
function validPath(value: string): boolean { return value.startsWith('/') && !value.startsWith('//') && !/[\\\s\x00-\x1f\x7f]/.test(value) && !/%(?:0[0-9a-f]|1[0-9a-f]|7f|5c)/i.test(value) && !/[{}]/.test(value.replace(/\{\{(?:month|date)\}\}/g, '')); }
const endpointPath = z.string().min(1).max(2048).refine(validPath, 'Use a root-relative path without credentials or unknown templates');
const safeHeaderNames = new Set(['user-agent', 'accept-language', 'origin', 'referer', 'x-requested-with']);
const headersSchema = z.record(z.string(), z.string().max(500).refine((value) => !/[\r\n\x00]/.test(value))).refine((headers) => Object.keys(headers).length <= 8 && Object.keys(headers).every((key) => safeHeaderNames.has(key.toLowerCase())), 'Unsupported check-in request header');
const requestSchema = z.object({ method: z.enum(['GET', 'POST']), path: endpointPath, body: z.record(z.string(), z.unknown()).optional(), headers: headersSchema.optional() }).strict().refine((request) => request.method === 'POST' || request.body === undefined, 'GET requests cannot have a body');
const timezoneSchema = z.string().min(1).max(80).refine((value) => { try { new Intl.DateTimeFormat('en', { timeZone: value }).format(); return true; } catch { return false; } }, 'Invalid IANA timezone');
const customConfigSchema = z.object({
  version: z.literal(1), mode: z.literal('custom'),
  statusRequest: requestSchema.refine((request) => request.method === 'GET', 'Status requests must use GET').nullable(),
  claimRequest: requestSchema,
  response: z.object({ envelope: z.enum(['code-data', 'raw']), statusSuccess: ruleSchema.optional(), checkedIn: ruleSchema.optional(), inactive: ruleSchema.optional(), eligible: ruleSchema.optional(), already: ruleSchema.optional(), claimSuccess: ruleSchema, rewardPath: fieldPath.optional(), statusRewardPath: fieldPath.optional(), streakPath: fieldPath.optional(), resetAtPath: fieldPath.optional() }).strict(),
  timeZone: timezoneSchema,
  reward: z.object({ unit: z.enum(['credit', 'USD', 'CNY']), multiplier: z.number().finite().positive().max(1_000_000).nullable() }).strict(),
}).strict();
const siteCheckinConfigSchema = z.union([z.object({ version: z.literal(1), mode: z.enum(['native', 'disabled']) }).strict(), customConfigSchema]);
export type SiteCheckinConfig = z.infer<typeof siteCheckinConfigSchema>;
export type CustomCheckinConfig = z.infer<typeof customConfigSchema>;
export type CheckinRequest = CustomCheckinConfig['claimRequest'];
export type CheckinOutcome = 'claimed' | 'already_done' | 'ready' | 'not_due' | 'inactive' | 'manual_required' | 'auth_required' | 'config_error' | 'claim_uncertain' | 'failed';
export type CustomCheckinResult = { success: boolean; outcome: CheckinOutcome; message: string; reward?: string; rawReward?: number; rewardUnit?: string; rewardAggregatable?: boolean; claimUncertain?: boolean; streak?: number; resetAt?: string };
function assertBounded(value: unknown, depth = 0): void { if (depth > 12) throw new Error('Check-in configuration is too deeply nested'); if (Array.isArray(value)) { if (value.length > 30) throw new Error('Check-in configuration list is too large'); for (const item of value) assertBounded(item, depth + 1); } else if (value && typeof value === 'object') { for (const [key, item] of Object.entries(value)) { if (forbiddenSegments.has(key)) throw new Error('Invalid configuration property'); assertBounded(item, depth + 1); } } }
// Legacy rows may still carry the removed per-site `schedule` field (and its
// timezone); drop it for backward compatibility so old rows keep parsing.
function stripLegacySchedule(value: unknown): unknown {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  const record = value as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(record, 'schedule')) return value;
  const { schedule, ...rest } = record;
  if (!rest.timeZone && schedule && typeof schedule === 'object' && !Array.isArray(schedule)) {
    const legacyZone = (schedule as Record<string, unknown>).timeZone;
    if (typeof legacyZone === 'string' && legacyZone.trim()) rest.timeZone = legacyZone;
  }
  return rest;
}
export function parseSiteCheckinConfig(input: unknown): SiteCheckinConfig | null { if (input == null) return null; const value = stripLegacySchedule(typeof input === 'string' ? JSON.parse(input) as unknown : input); const serialized = JSON.stringify(value); if (!serialized || serialized.length > 32_000) throw new Error('Check-in configuration exceeds 32 KB'); assertBounded(value); if (/\{\{(?!month\}\}|date\}\})/.test(serialized)) throw new Error('Unknown check-in template'); return siteCheckinConfigSchema.parse(value); }
export function getCheckinField(input: unknown, path: string): unknown { let current = input; for (const key of path.split('.')) { if (forbiddenSegments.has(key) || !current || typeof current !== 'object' || !Object.prototype.hasOwnProperty.call(current, key)) return undefined; current = (current as Record<string, unknown>)[key]; } return current; }
export function matchesCheckinRule(input: unknown, rule: CheckinRule): boolean { if ('all' in rule) return rule.all.every((item) => matchesCheckinRule(input, item)); if ('any' in rule) return rule.any.some((item) => matchesCheckinRule(input, item)); const value = getCheckinField(input, rule.path); if (rule.op === 'exists') return value !== undefined && value !== null; if (rule.op === 'eq') return value === rule.value; if (rule.op === 'ne') return value !== undefined && value !== rule.value; return typeof value === 'number' && Number.isFinite(value) && typeof rule.value === 'number' && value >= rule.value; }
export function checkinClock(now: Date, timeZone: string): { day: string; month: string; time: string } { const parts = new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(now); const get = (part: string) => parts.find((item) => item.type === part)?.value || ''; const month = `${get('year')}-${get('month')}`; return { month, day: `${month}-${get('day')}`, time: `${get('hour')}:${get('minute')}` }; }
export function resolveCheckinUrl(base: string, path: string, timeZone: string, now = new Date()): string { if (!validPath(path)) throw new Error('Invalid check-in path'); const origin = new URL(base); if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password) throw new Error('Invalid site origin'); const clock = checkinClock(now, timeZone); const target = new URL(path.replace(/\{\{month\}\}/g, clock.month).replace(/\{\{date\}\}/g, clock.day), origin.origin); if (target.origin !== origin.origin || target.username || target.password || target.hash) throw new Error('Check-in must remain on the site origin'); return target.toString(); }
export const CHECKIN_PRESETS = [{ id: 'panel', name: '面板签到' }, { id: 'custom', name: '自定义活动签到' }, { id: 'redeem', name: '兑换签到' }, { id: 'signin', name: '每日签到' }, { id: 'claim', name: '每日领取' }, { id: 'perks', name: '福利签到' }] as const;
export type CheckinPresetId = typeof CHECKIN_PRESETS[number]['id'];
const eq = (path: string, value: string | number | boolean): CheckinRule => ({ path, op: 'eq', value }); const gte = (path: string, value: number): CheckinRule => ({ path, op: 'gte', value });
const presetPaths: Record<CheckinPresetId, [string, string]> = { panel: ['/api/v1/user/checkin', '/api/v1/user/checkin'], custom: ['/api/checkin/status', '/api/checkin'], redeem: ['/api/v1/redeem/checkin?month={{month}}&page=1&page_size=1', '/api/v1/redeem/checkin'], signin: ['/api/v1/check-in/status', '/api/v1/check-in'], claim: ['/claim/api/status', '/claim/api/daily'], perks: ['/perks/api/status', '/perks/api/checkin'] };
export function createCheckinPreset(id: CheckinPresetId): CustomCheckinConfig { const [statusPath, claimPath] = presetPaths[id]; return buildCheckinConfig(id, statusPath, claimPath); }
export function buildCheckinConfig(id: CheckinPresetId, statusPath: string, claimPath: string): CustomCheckinConfig { const checked = { panel: 'claimed_today', custom: 'checked_in', redeem: 'checked_in', signin: 'checked_in_today', claim: 'claimed_today', perks: 'checkin.done' }[id]; const reward = { panel: 'amount', custom: 'amount', redeem: 'reward', signin: 'reward_amount', claim: 'amount', perks: 'amount' }[id]; const config: CustomCheckinConfig = { version: 1, mode: 'custom', statusRequest: { method: 'GET', path: statusPath }, claimRequest: { method: 'POST', path: claimPath }, response: { envelope: id === 'claim' || id === 'perks' ? 'raw' : 'code-data', checkedIn: eq(checked, true), inactive: eq(id === 'perks' ? 'checkin.enabled' : 'enabled', false), already: { any: [eq('reason', 'CHECKIN_ALREADY_CLAIMED'), eq('already_checked_in', true), eq('data.already_checked_in', true)] }, claimSuccess: gte(reward, 0), rewardPath: reward, statusRewardPath: id === 'signin' ? 'today_reward' : id === 'claim' ? 'available' : id === 'perks' ? 'checkin.amount' : reward }, timeZone: 'Asia/Shanghai', reward: { unit: 'credit', multiplier: null } }; if (id === 'custom') config.response.eligible = eq('can_checkin', true); if (id === 'claim') config.response.eligible = gte('available', 0.01); if (id === 'perks') config.response.inactive = { any: [eq('checkin.enabled', false), eq('user.banned', true)] }; if (id === 'redeem') config.response.streakPath = 'consecutive_days'; if (id === 'signin') config.response.streakPath = 'current_streak'; if (id === 'custom' || id === 'perks') config.response.streakPath = 'streak'; if (id === 'custom' || id === 'redeem') config.response.resetAtPath = 'next_reset_at'; return config; }
/**
 * Pick a protocol for a status response so the user only has to supply the two
 * endpoints. Known shapes are recognised; an unknown shape returns null and the
 * caller keeps the site on native check-in instead of guessing rules.
 */
export function inferCheckinPreset(status: unknown): CheckinPresetId | null {
  if (!status || typeof status !== 'object' || Array.isArray(status)) return null;
  const root = status as Record<string, unknown>;
  const hasEnvelope = Object.prototype.hasOwnProperty.call(root, 'code');
  const data = root.data && typeof root.data === 'object' && !Array.isArray(root.data) ? root.data as Record<string, unknown> : null;
  if (hasEnvelope) {
    if (!data) return null;
    if (Object.prototype.hasOwnProperty.call(data, 'claimed_today')) return 'panel';
    if (Object.prototype.hasOwnProperty.call(data, 'checked_in')) return 'redeem';
    if (Object.prototype.hasOwnProperty.call(data, 'checked_in_today')) return 'signin';
    if (Object.prototype.hasOwnProperty.call(data, 'can_checkin')) return 'custom';
    return null;
  }
  const checkin = root.checkin && typeof root.checkin === 'object' && !Array.isArray(root.checkin) ? root.checkin as Record<string, unknown> : null;
  if (checkin && Object.prototype.hasOwnProperty.call(checkin, 'done')) return 'perks';
  if (Object.prototype.hasOwnProperty.call(root, 'available') || Object.prototype.hasOwnProperty.call(root, 'claimed_amount') || Object.prototype.hasOwnProperty.call(root, 'claimed_today')) return 'claim';
  return null;
}
