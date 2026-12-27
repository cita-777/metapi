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

it.each([undefined, 10, 0])('空闲通道初始权重 %s，交替设为 99% 时权重不会溢出', (idleWeight) => {
  let active = [{ id: 'a', weight: 10 }, { id: 'b', weight: 10 }];
  let idle = idleWeight === undefined ? [] : [{ id: 'idle', weight: idleWeight }];
  for (let turn = 0; turn < 10; turn += 1) {
    const target = turn % 2 === 0 ? 'a' : 'b';
    const weights = weightsFor(active, new Map(), new Map([[target, 99]]), idle);
    for (const weight of weights.values()) {
      expect(Number.isSafeInteger(weight)).toBe(true);
      expect(weight).toBeGreaterThanOrEqual(0);
      expect(weight).toBeLessThanOrEqual(999_999);
    }
    active = active.map(({ id }) => ({ id, weight: weights.get(id)! }));
    idle = idle.map(({ id }) => ({ id, weight: weights.get(id)! }));
    expect(sharesOf(active, new Map()).get(target)).toBeCloseTo(99);
  }
});

it('溢出时按含基础值的比例缩小整档，空闲通道也保留相对分量', () => {
  const active = [{ id: 'a', weight: 10 }, { id: 'b', weight: 199_990 }];
  const weights = weightsFor(active, new Map(), new Map([['a', 99]]), [{ id: 'idle', weight: 99_990 }]);
  expect(Object.fromEntries(weights)).toEqual({ a: 1970, b: 10, idle: 0 });
});

it('空闲通道先触及上限时也限制整档放大倍数', () => {
  const weights = weightsFor(channels, new Map(), new Map([['a', 1]]), [{ id: 'idle', weight: 999_999 }]);
  expect(Object.fromEntries(weights)).toEqual({ a: 0, b: 30, idle: 999_999 });
});

it('可见的两段占满 100% 时，另一条概率被舍入为零也不会导致除零', () => {
  const weights = weightsFor([...channels, { id: 'c', weight: 0 }], new Map(), new Map([['a', 60], ['b', 40]]));
  expect([...weights.values()].every(Number.isSafeInteger)).toBe(true);
  expect((weights.get('a')! + 10) / (weights.get('b')! + 10)).toBeCloseTo(1.5);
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
