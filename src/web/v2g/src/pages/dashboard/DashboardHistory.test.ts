import { describe, expect, it } from 'vitest';
import { availabilityState, siteTrendSeries, type SiteTrendDay } from './DashboardHistory';

it.each([
  [null, 'off'],
  [100, 'on'],
  [95, 'on'],
  [94.9, 'warn'],
  [50, 'warn'],
  [49, 'error'],
  [0, 'error'],
])('可用率 %s 对应的灯是 %s', (percent, state) => {
  expect(availabilityState(percent)).toBe(state);
});

describe('站点趋势', () => {
  const day = (date: string, spends: number[]): SiteTrendDay => ({
    date,
    sites: Object.fromEntries(spends.map((spend, index) => [`站点 ${index + 1}`, { spend, calls: spend * 10 }])),
  });

  it('按合计从多到少排，多出来的合成“其他”，每天的总数不变', () => {
    const { series, rows, total } = siteTrendSeries(
      [day('2026-12-01', [1, 2, 3, 4, 5, 6]), day('2026-12-02', [1, 2, 3, 4, 5, 6])],
      'spend',
    );
    expect(series.map((item) => item.label)).toEqual(['站点 6', '站点 5', '站点 4', '站点 3', '其他']);
    expect(rows[0]).toEqual({ date: '12-01', site0: 6, site1: 5, site2: 4, site3: 3, rest: 3 });
    expect(total).toBe(42);
  });

  it('只多出一个站点时直接写名字，没有用过的站点不画', () => {
    const { series } = siteTrendSeries([day('2026-12-01', [1, 2, 3, 4, 5, 0])], 'calls');
    expect(series.map((item) => item.label)).toEqual(['站点 5', '站点 4', '站点 3', '站点 2', '站点 1']);
  });

  it('某天没有记录的站点按 0 画', () => {
    const { rows } = siteTrendSeries([{ date: '2026-12-01', sites: {} }, day('2026-12-02', [2])], 'spend');
    expect(rows.map((row) => row.site0)).toEqual([0, 2]);
  });

  it('没有数据', () => {
    expect(siteTrendSeries([], 'spend')).toEqual({ series: [], rows: [], total: 0 });
  });
});
