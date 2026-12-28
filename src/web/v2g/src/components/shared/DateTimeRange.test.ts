import { afterEach, expect, it, vi } from 'vitest';
import { dateTimeRangeLabel, normalizeLocalDateInput, readDateTime } from './DateTimeRange';

afterEach(() => vi.unstubAllEnvs());

it.each([
  ['date', '', ''],
  ['date', ' 2026-12-01 ', '2026-12-01'],
  ['date', '2028-02-29', '2028-02-29'],
  ['date', '2026-02-29', null],
  ['date', '2026-13-01', null],
  ['date', '2026-12-1', null],
  ['date', '2026-12-01 10:00', null],
  ['datetime', '2026-12-01 09:05', '2026-12-01T09:05'],
  ['datetime', '2026-12-01T23:59', '2026-12-01T23:59'],
  ['datetime', '2026-12-01 24:00', null],
  ['datetime', '2026-12-01 10:60', null],
  ['datetime', '2026-12-01', null],
] as const)('%s 输入“%s”得到 %s', (precision, text, expected) => {
  expect(normalizeLocalDateInput(text, precision)).toBe(expected);
});

it.each([
  [' 2026-12-01 09:05 ', '2026-12-01T09:05'],
  ['2026-11-01T05:00:00.000Z', '2026-11-01T05:00:00.000Z'],
  ['2026-11-01T01:00:45-04:00', '2026-11-01T01:00:45-04:00'],
  ['2028-02-29T14:02:03.456+05:30', '2028-02-29T14:02:03.456+05:30'],
  ['2026-02-29T01:00:00.000Z', null],
  ['2026-02-30T01:00:00+05:30', null],
  ['2026-03-10T24:00:00Z', null],
  ['2026-03-10T10:00:60Z', null],
  ['2026-03-10T10:00:00+24:00', null],
  ['2026-03-10T10:00:00+05:60', null],
  ['2026-03-10T10:00:00.000', null],
  ['2026-03-10T10:00:00Zextra', null],
  ['', null],
] as const)('地址里的时间 %s 保留本地分钟或精确时刻，非法值不参与查询', (text, expected) => {
  expect(readDateTime(text)).toBe(expected);
});

it('回拨时两个 01 点在地址里相差一小时，时间标签标明第二个 01 点的偏移', () => {
  vi.stubEnv('TZ', 'America/New_York');
  const from = readDateTime('2026-11-01T05:00:00.000Z');
  const to = readDateTime('2026-11-01T06:00:00.000Z');
  expect(Date.parse(to!) - Date.parse(from!)).toBe(3_600_000);
  expect(dateTimeRangeLabel(from, to)).toBe('2026-11-01 01:00 – 2026-11-01 01:00 UTC-05:00');
});

it('时间标签显示本地日期、秒和毫秒，手填的时间保持原样', () => {
  vi.stubEnv('TZ', 'Asia/Kolkata');
  expect(dateTimeRangeLabel('2026-11-01T23:34:45.123Z', '2026-11-02T06:05'))
    .toBe('2026-11-02 05:04:45.123 – 2026-11-02 06:05');
  expect(dateTimeRangeLabel(null, null)).toBeNull();
});
