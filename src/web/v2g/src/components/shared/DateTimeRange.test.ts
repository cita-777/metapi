import { expect, it } from 'vitest';
import { normalizeLocalDateInput } from './DateTimeRange';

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
