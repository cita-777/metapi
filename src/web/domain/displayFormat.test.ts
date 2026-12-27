import { describe, expect, it } from 'vitest';
import {
  formatCompactNumber, formatCompactUsd, formatUsd, formatInteger,
  formatDurationMs, formatDateTimeLocal, formatTimeLocal, parseServerUtcDateTime,
  formatDayLabel, formatRelativeTime,
} from './displayFormat';

describe('统一展示格式', () => {
  it('统一金额前缀、大小金额精度，紧凑值仍可提供完整金额', () => {
    expect(formatUsd(0)).toBe('$0.00');
    expect(formatUsd(838.0983)).toBe('$838.10');
    expect(formatUsd(1.14244)).toBe('$1.14');
    expect(formatUsd(0.123456)).toBe('$0.1235');
    expect(formatUsd(0.0000123456)).toBe('$0.00001235');
    expect(formatUsd(-0.0000123456)).toBe('-$0.00001235');
    expect(formatUsd(0.99999)).toBe('$1.00');
    expect(formatUsd(-0)).toBe('$0.00');
    expect(formatCompactUsd(1504667.0355)).toBe('$1.50M');
    expect(formatUsd(1504667.0355, { exact: true })).toBe('$1,504,667.0355');
    expect(formatCompactUsd(317408.68)).toBe('$317.41K');
    expect(formatCompactUsd(-1504667)).toBe('-$1.50M');
    expect(formatUsd(Number.NaN)).toBe('未知');
    expect(formatUsd(null)).toBe('未知');
  });

  it('固定小数位保留负号和尾零，完整金额和大额缩写优先，未知值保持未知', () => {
    expect(formatUsd(-0.001, { decimals: 4 })).toBe('-$0.0010');
    expect(formatUsd(1.23456, { decimals: 3 })).toBe('$1.235');
    expect(formatUsd(-0, { decimals: 0 })).toBe('$0');
    expect(formatUsd(1200, { decimals: 4, compact: true })).toBe('$1.20K');
    expect(formatUsd(0.00123, { decimals: 2, exact: true })).toBe('$0.00123');
    expect(formatUsd(null, { decimals: 2 })).toBe('未知');
    expect(formatUsd(Number.NaN, { decimals: 2 })).toBe('未知');
  });

  it('完整金额保留非缩写数值，移除浮点尾数和尾随零，极小费用保持非零', () => {
    expect(formatUsd(1504667.0355160001, { exact: true })).toBe('$1,504,667.035516');
    expect(formatUsd(317408.67944591976, { exact: true })).toBe('$317,408.679446');
    expect(formatUsd(106883.92030188015, { exact: true })).toBe('$106,883.920302');
    expect(formatUsd(0.1 + 0.2, { exact: true })).toBe('$0.3');
    expect(formatUsd(12.340000000000002, { exact: true })).toBe('$12.34');
    expect(formatUsd(-12.000000000000002, { exact: true })).toBe('-$12');
    expect(formatUsd(0.0000123456789, { exact: true })).toBe('$0.0000123457');
    expect(formatUsd(0.0000000123456789, { exact: true })).toBe('$0.0000000123457');
    expect(formatUsd(0, { exact: true })).toBe('$0');
    expect(formatUsd(null, { exact: true })).toBe('未知');
  });

  it('大整数支持 B/T、计数徽标用 K，并处理跨数量级进位', () => {
    expect(formatCompactNumber(1875598643)).toBe('1.88B');
    expect(formatCompactNumber(15916)).toBe('15.9K');
    expect(formatCompactNumber(778)).toBe('778');
    expect(formatCompactNumber(960000)).toBe('960.0K');
    expect(formatCompactNumber(999999)).toBe('1.00M');
    expect(formatCompactNumber(1e12)).toBe('1.00T');
    expect(formatInteger(208137)).toBe('208,137');
    expect(formatInteger(Infinity)).toBe('未知');
  });

  it('毫秒和秒统一保留空格，区分零和缺值', () => {
    expect(formatDurationMs(0)).toBe('0 ms');
    expect(formatDurationMs(999)).toBe('999 ms');
    expect(formatDurationMs(1000)).toBe('1.0 s');
    expect(formatDurationMs(36718)).toBe('36.7 s');
    expect(formatDurationMs(20005)).toBe('20.0 s');
    expect(formatDurationMs(19546)).toBe('19.5 s');
    expect(formatDurationMs(null)).toBe('未知');
    expect(formatDurationMs(-1)).toBe('未知');
  });

  it('UTC SQL、ISO 和时区偏移指向同一时刻，保留本地时区与跨日语义', () => {
    expect(formatTimeLocal('2026-12-09 04:04:48', 'zh-CN', 'Asia/Shanghai')).toBe('12:04');
    const values = ['2026-12-09 04:04:48', '2026-12-09T04:04:48Z', '2026-12-09T12:04:48+08:00', '2026-12-09 12:04:48+08'];
    for (const value of values) expect(formatDateTimeLocal(value, 'zh-CN', 'Asia/Shanghai')).toBe('2026/12/09 12:04:48');
    expect(formatDateTimeLocal('2026-12-03T09:24:46.319Z', 'zh-CN', 'Asia/Shanghai')).toBe('2026/12/03 17:24:46');
    expect(formatDateTimeLocal('2026-12-09 20:04:48', 'zh-CN', 'Asia/Shanghai')).toBe('2026/12/10 04:04:48');
    expect(formatDateTimeLocal('2026-12-09 04:04:48', 'zh-CN', 'America/New_York')).toBe('2026/12/08 23:04:48');
    expect(formatDateTimeLocal('2026-12-09', 'zh-CN', 'Asia/Shanghai')).toBe('2026/12/09 08:00:00');
    expect(formatDateTimeLocal('invalid-time')).toBe('invalid-time');
    expect(parseServerUtcDateTime('2026-12-09 04:04:48')?.toISOString()).toBe('2026-12-09T04:04:48.000Z');
  });

  it.each([
    ['2026-12-09T03:59:30Z', '刚刚'],
    ['2026-12-09T04:00:30Z', '刚刚'],
    ['2026-12-09 03:55:01', '4 分钟前'],
    ['2026-12-09T02:01:00Z', '1 小时前'],
    ['2026-12-08T03:00:00Z', '1 天前'],
    ['2026-12-05T03:00:00Z', '4 天前'],
    ['2026-10-01T00:00:00Z', '2 个月前'],
    ['2026-12-09T06:30:00Z', '2 小时后'],
    ['invalid', 'invalid'],
    [null, '-'],
  ])('相对时间 %s 是“%s”', (value, expected) => {
    expect(formatRelativeTime(value, 'zh', Date.parse('2026-12-09T04:00:00Z'))).toBe(expected);
  });

  it('按本地日历分组：零点前后算两天，不是今年的带年份', () => {
    const now = new Date(2026, 11, 9, 0, 30).getTime();
    const at = (...parts: [number, number, number, number, number]) => new Date(...parts).toISOString();
    expect(formatDayLabel(at(2026, 11, 9, 0, 1), 'zh', now)).toBe('今天');
    expect(formatDayLabel(at(2026, 11, 8, 23, 59), 'zh', now)).toBe('昨天');
    expect(formatDayLabel(at(2026, 11, 7, 12, 0), 'zh', now)).toBe('12月7日 周一');
    expect(formatDayLabel(at(2025, 11, 31, 12, 0), 'zh', now)).toBe('2025年12月31日 周三');
    expect(formatDayLabel(at(2026, 11, 8, 12, 0), 'en', now)).toBe('yesterday');
    expect(formatDayLabel(null, 'zh', now)).toBe('时间未知');
  });
});
