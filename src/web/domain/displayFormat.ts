// 展示层统一规则：USD 使用 $；整数分组；KPI 从 1,000 起缩写。
// 不足 1 美元按有效数字写，至少两位小数，一列金额才对得齐。
// 完整金额用于 title，保留非缩写金额并去除浮点噪声，不参与计费计算。
import { parseServerUtcDateTime } from './checkinLogTime.js';

export { formatDateTimeLocal, formatDateTimeMinuteLocal, formatTimeLocal, parseServerUtcDateTime } from './checkinLogTime.js';

type DisplayNumber = number | null | undefined;
const integer = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
const money = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const smallMoney = new Intl.NumberFormat('en-US', { maximumSignificantDigits: 4 });
const seconds = new Intl.NumberFormat('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const exactMoney = new Intl.NumberFormat('en-US', { maximumFractionDigits: 6 });
const exactSmallMoney = new Intl.NumberFormat('en-US', { maximumSignificantDigits: 6 });
const compactUnits = [
  { scale: 1e12, suffix: 'T' },
  { scale: 1e9, suffix: 'B' },
  { scale: 1e6, suffix: 'M' },
  { scale: 1e3, suffix: 'K' },
];

function isKnown(value: DisplayNumber): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

export function formatInteger(value: DisplayNumber): string {
  return isKnown(value) ? integer.format(value) : '未知';
}

function compact(value: number, currency = false): string {
  const abs = Math.abs(value);
  // 进位到下一数量级，避免 999999 显示为 1000.0K。
  let index = compactUnits.findIndex(({ scale }) => abs >= scale);
  if (index < 0) return integer.format(value);
  const current = compactUnits[index]!;
  if (index > 0 && Number((abs / current.scale).toFixed(currency || current.scale >= 1e6 ? 2 : 1)) >= 1000) index -= 1;
  const unit = compactUnits[index]!;
  const digits = currency || unit.scale >= 1e6 ? 2 : 1;
  return `${(value / unit.scale).toFixed(digits)}${unit.suffix}`;
}

export function formatCompactNumber(value: DisplayNumber): string {
  return isKnown(value) ? compact(value) : '未知';
}

/** `decimals`：几笔金额要放在一起比时，用一样多的小数位。 */
export function formatUsd(
  value: DisplayNumber,
  options: { compact?: boolean; exact?: boolean; decimals?: number } = {},
): string {
  if (!isKnown(value)) return '未知';
  const abs = Math.abs(value);
  const sign = value < 0 ? '-' : '';
  const amount = options.exact
    ? abs > 0 && abs < 1 ? exactSmallMoney.format(abs) : exactMoney.format(abs)
    : options.compact && abs >= 1_000
      ? compact(abs, true)
      : options.decimals !== undefined
      ? abs.toFixed(options.decimals)
      : abs > 0 && abs < 1 && Number(abs.toPrecision(4)) < 1
        ? smallMoney.format(abs).replace(/\.\d$/, '$&0')
        : money.format(abs);
  return `${sign}$${amount}`;
}

export function formatCompactUsd(value: DisplayNumber): string {
  return formatUsd(value, { compact: true });
}

const relativeUnits = [
  { unit: 'year', seconds: 31_536_000 },
  { unit: 'month', seconds: 2_592_000 },
  { unit: 'day', seconds: 86_400 },
  { unit: 'hour', seconds: 3_600 },
  { unit: 'minute', seconds: 60 },
] as const;

/** 距现在多久，例如“5 分钟前”。按经过的时间算，不写“昨天”，以免和日历对不上。界面上把完整时间放在 title。 */
export function formatRelativeTime(value: string | null | undefined, language: 'zh' | 'en' = 'zh', now = Date.now()): string {
  const date = parseServerUtcDateTime(value);
  if (!date) return value || '-';
  const elapsed = (date.getTime() - now) / 1000;
  const match = relativeUnits.find((entry) => Math.abs(elapsed) >= entry.seconds);
  if (!match) return language === 'zh' ? '刚刚' : 'just now';
  const text = new Intl.RelativeTimeFormat(language === 'zh' ? 'zh-CN' : 'en-US')
    .format(Math.trunc(elapsed / match.seconds), match.unit);
  // 别处的数字和中文之间都空一格，这里也一样。
  return language === 'zh' ? text.replace(/(\d)(?=\p{Script=Han})/u, '$1 ') : text;
}

/** 记录按天分组时的标题：今天、昨天，更早的写日期，不是今年的带年份。 */
export function formatDayLabel(value: string | null | undefined, language: 'zh' | 'en' = 'zh', now = Date.now()): string {
  const date = parseServerUtcDateTime(value);
  if (!date) return language === 'zh' ? '时间未知' : 'Unknown date';
  const locale = language === 'zh' ? 'zh-CN' : 'en-US';
  const today = new Date(now);
  const midnight = (day: Date) => new Date(day.getFullYear(), day.getMonth(), day.getDate()).getTime();
  // 夏令时切换的那天不是 24 小时，四舍五入到整天。
  const days = Math.round((midnight(date) - midnight(today)) / 86_400_000);
  if (days === 0 || days === -1) return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(days, 'day');
  // 中文的日期和星期连在一起不好读，中间空一格。
  return new Intl.DateTimeFormat(locale, {
    ...(date.getFullYear() === today.getFullYear() ? {} : { year: 'numeric' }),
    month: 'long',
    day: 'numeric',
    weekday: 'short',
  })
    .formatToParts(date)
    .map((part) => (language === 'zh' && part.type === 'weekday' ? ` ${part.value}` : part.value))
    .join('');
}

export function formatDurationMs(value: DisplayNumber): string {
  if (!isKnown(value) || value < 0) return '未知';
  return value < 1000
    ? `${integer.format(value)} ms`
    : `${seconds.format(value / 1000)} s`;
}
