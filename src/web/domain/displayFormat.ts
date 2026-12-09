// 展示层统一规则：USD 使用 $；整数分组；KPI 从 1,000 起缩写。
// 完整金额用于 title，保留非缩写金额并去除浮点噪声，不参与计费计算。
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

export function formatUsd(value: DisplayNumber, options: { compact?: boolean; exact?: boolean } = {}): string {
  if (!isKnown(value)) return '未知';
  const abs = Math.abs(value);
  const sign = value < 0 ? '-' : '';
  const amount = options.exact
    ? abs > 0 && abs < 1 ? exactSmallMoney.format(abs) : exactMoney.format(abs)
    : options.compact && abs >= 1_000
      ? compact(abs, true)
      : abs > 0 && abs < 1 && Number(abs.toPrecision(4)) < 1
        ? smallMoney.format(abs)
        : money.format(abs);
  return `${sign}$${amount}`;
}

export function formatCompactUsd(value: DisplayNumber): string {
  return formatUsd(value, { compact: true });
}

export function formatDurationMs(value: DisplayNumber): string {
  if (!isKnown(value) || value < 0) return '未知';
  return value < 1000
    ? `${integer.format(value)} ms`
    : `${seconds.format(value / 1000)} s`;
}

export function getGreeting(date = new Date()): string {
  const hour = date.getHours();
  if (hour < 6) return '夜深了';
  if (hour < 12) return '早上好';
  if (hour < 13) return '中午好';
  if (hour < 18) return '下午好';
  return '晚上好';
}
