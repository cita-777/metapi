import { z } from 'zod';

const id = z.int().min(1);
const status = z.enum(['success', 'skipped', 'failed']);
const count = z.int().nonnegative();
const nullableText = z.string().nullable();

// HTTP 查询参数是字符串。只转换十进制整数字面量，不能把空白、布尔值或数组当作数字。
const integer = (range) => z.preprocess((value) =>
  typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value) ? Number(value) : value, range);

// Date.parse 只负责带时区的整秒。小数部分去掉末尾的零，保留前导零即可按字典序精确比较。
function instantParts(value) {
  const wholeSecondMs = Date.parse(value.replace(/\.\d+/, ''));
  const fraction = value.match(/\.(\d*[1-9])/)?.[1] ?? '';
  return { wholeSecondMs, fraction };
}

// 日志只存整秒。半开区间的两端遇到非零小数都进到下一秒。
export function checkinLogSecondBoundary(value) {
  if (value === undefined) return undefined;
  const { wholeSecondMs, fraction } = instantParts(value);
  return new Date(wholeSecondMs + (fraction ? 1000 : 0)).toISOString();
}

const instant = z.iso.datetime({ offset: true }).refine((value) => Number.isFinite(instantParts(value).wholeSecondMs));
export const listCheckinLogsQuerySchema = z.strictObject({
  limit: integer(id.max(100).default(30)),
  offset: integer(count.default(0)),
  accountId: integer(id).optional(),
  siteId: integer(id).optional(),
  q: z.string().max(200).default(''),
  status: z.enum(['all', ...status.options]).default('all'),
  from: instant.optional(),
  to: instant.optional(),
  includeDetached: z.preprocess((value) => {
    if (value === '1' || value === 'true') return true;
    if (value === '0' || value === 'false') return false;
    return value;
  }, z.boolean().default(false)),
}).refine(({ from, to }) => {
  if (!from || !to) return true;
  const start = instantParts(from);
  const end = instantParts(to);
  return start.wholeSecondMs === end.wholeSecondMs ? start.fraction < end.fraction : start.wholeSecondMs < end.wholeSecondMs;
}, { path: ['to'] });

export const checkinLogSchema = z.strictObject({
  id, accountId: id.nullable(), accountName: nullableText, siteId: id.nullable(), siteName: nullableText,
  identityRevision: id.nullable(), status, message: nullableText, reward: nullableText,
  presetId: nullableText, presetLabel: nullableText, outcomeLabel: z.string(),
  rewardKind: z.enum(['balance', 'points', 'welfare', 'expiring']).nullable(),
  verificationState: z.enum(['verified', 'unverified', 'not_applicable']).nullable(),
  balanceReward: z.number().nonnegative(), createdAt: nullableText, canRetry: z.boolean(),
}).refine((row) => row.accountId !== null || !row.canRetry)
  .refine((row) => row.balanceReward === 0 || (row.status === 'success'
    && row.verificationState !== 'unverified' && (row.rewardKind === 'balance' || (!row.rewardKind && !row.presetId))));

export const listCheckinLogsPageSchema = z.strictObject({
  items: z.array(checkinLogSchema).max(100), total: count, limit: id.max(100), offset: count,
  summary: z.strictObject({ success: count, skipped: count, failed: count }),
  retryAccountIds: z.array(id).max(500), retryLimitReached: z.boolean(),
}).refine((page) => page.items.length <= page.limit && page.total === page.summary.success + page.summary.skipped + page.summary.failed);

export const checkinTriggerSchema = z.union([
  z.strictObject({ accountId: id }),
  z.strictObject({ accountIds: z.array(id).min(1).max(500).optional() }),
]);
export const checkinScheduleSchema = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('cron'), cron: z.string().trim().min(1) }),
  z.strictObject({ mode: z.literal('interval'), intervalHours: id.max(24) }),
]);
export const checkinTaskResultSchema = z.strictObject({
  results: z.array(z.strictObject({ accountId: id, status, message: z.string() })),
  summary: z.strictObject({ total: count, success: count, skipped: count, failed: count }),
});
