import { expect, it } from 'vitest';
import { formatTimeLocal } from '../../../../domain/displayFormat';
import { clockTicks, trendHours } from './trend';

const start = new Date(2026, 0, 10).getTime();
const hour = 3_600_000;
const bucket = {
  id: '0', label: '00', fullLabel: new Date(start).toISOString(),
  calls: 10, spend: 2, tokens: 2400, successRate: 100, complete: true,
};

it('按所选指标的最高值计算高度，失败数和比例一起决定灯色', () => {
  const rows = trendHours([
    { ...bucket, calls: 0, spend: 0, successRate: null },
    { ...bucket, successRate: 80 },
    { ...bucket, calls: 15, spend: 4, successRate: 80 },
    { ...bucket, successRate: 50 },
  ], 'spend', String);
  expect(rows.map(({ state, level, failed }) => [state, level, failed])).toEqual([
    ['off', 0, 0], ['on', 0.5, 2], ['warn', 1, 3], ['error', 0.5, 5],
  ]);
  expect(rows[2]!.status).toBe('4，15 次调用，3 次失败');
});

it('统计不完整时不写成零，跨天的结束时刻按下一小时显示', () => {
  const fullLabel = new Date(start - hour).toISOString();
  const [row] = trendHours([{ ...bucket, fullLabel, tokens: Number.NaN, complete: false }], 'tokens', String);
  expect(row).toMatchObject({ start: start - hour, end: start, level: 0, value: Number.NaN, status: '统计不完整，10 次调用' });
  expect(row!.name).toBe(formatTimeLocal(fullLabel) + '–' + formatTimeLocal(bucket.fullLabel));
  expect(trendHours([], 'calls', String)).toEqual([]);
});

it('整天只写中间三个本地整点，靠近边缘的刻度和空区间都不画', () => {
  expect(clockTicks(start, start + 24 * hour)).toEqual([
    { at: 0.25, label: '06:00' }, { at: 0.5, label: '12:00' }, { at: 0.75, label: '18:00' },
  ]);
  expect(clockTicks(start - 60_000, start + 6 * hour + 60_000)).toEqual([]);
  expect(clockTicks(start, start)).toEqual([]);
});
