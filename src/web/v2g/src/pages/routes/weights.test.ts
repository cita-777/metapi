import { expect, it } from 'vitest';
import { wholePercents } from './routePresentation';
import { ratesOf, sharesOf, weightsFor } from './weights';

const channels = [{ id: 'a', weight: 0 }, { id: 'b', weight: 30 }];

it('权重加上基础值后再乘各通道的倍率，没有预览时倍率为一', () => {
  expect([...sharesOf(channels, new Map()).values()]).toEqual([20, 80]);
  const rates = ratesOf(channels, new Map([['a', 50], ['b', 50]]));
  expect(rates.get('a')).toBeCloseTo(1.6);
  expect(rates.get('b')).toBeCloseTo(0.4);
  expect([...sharesOf(channels, rates).values()]).toEqual([50, 50]);
  expect(ratesOf(channels, new Map([['a', 0], ['b', 100]]))).toEqual(new Map([['b', 1]]));
});

it('按份额反推权重，足够时只改目标，必须放大整档时备用通道也按比例放大', () => {
  const write = (share: number) => weightsFor(channels, new Map(), new Map([['a', share]]), [{ id: 'idle', weight: 10 }]);
  expect(Object.fromEntries(write(50))).toEqual({ a: 30, b: 30, idle: 10 });
  const weights = write(1);
  const adjusted = channels.map(({ id }) => ({ id, weight: weights.get(id)! }));
  expect(sharesOf(adjusted, new Map()).get('a')).toBeCloseTo(1);
  expect(weights.get('a')).toBe(0);
  expect((weights.get('b')! + 10) / (weights.get('idle')! + 10)).toBe(2);
});

it('分配零头后合计为 100，等分、接近整数、手填份额和不到 1% 的份额都保留含义', () => {
  const round = (parts: number[], typed?: number) => {
    const result = wholePercents(new Map(parts.map((value, i) => [String(i), value])),
      typed === undefined ? undefined : new Map([['0', typed]]));
    const values = [...result.values()];
    expect(values.reduce((total, value) => total + value, 0)).toBeCloseTo(100);
    return values;
  };
  expect(round([100 / 3, 100 / 3, 100 / 3])).toEqual([34, 33, 33]);
  expect(round([49.996, 50.004])).toEqual([50, 50]);
  expect(round([33.2, 33.3, 33.5], 34)).toEqual([34, 33, 33]);
  expect(round([0.2, 99.8])).toEqual([0.2, 99.8]);
  expect(wholePercents(new Map())).toEqual(new Map());
});
