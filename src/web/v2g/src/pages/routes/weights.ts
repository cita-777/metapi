import type { RouteChannel } from './routePresentation';

type Weighted = Pick<RouteChannel, 'id' | 'weight'>;

/** 服务端先给每条通道的权重都加上它，所以权重是 0 也能分到一点。 */
const BASE = 10;
/** 和通道行的权重输入上限一致。 */
const MAX_WEIGHT = 999_999;

/**
 * 同样一份权重在每条通道上值多少请求，一档里平均是 1。价格低、余额多的值得多。
 * 它和权重本身无关，所以改权重时不用等服务端，就知道请求会怎么分。
 */
export type Rates = ReadonlyMap<string, number>;

const add = (values: readonly number[]) => values.reduce((sum, value) => sum + value, 0);

/** 从服务端算出的比例反推。没有分到请求的不知道值多少，不在里面。 */
export function ratesOf(channels: readonly Weighted[], shares: ReadonlyMap<string, number>): Map<string, number> {
  const known = channels.flatMap(({ id, weight }) => {
    const share = shares.get(id) ?? 0;
    return share > 0 ? [[id, share / (weight + BASE)] as const] : [];
  });
  const mean = add(known.map(([, rate]) => rate)) / known.length;
  return new Map(known.map(([id, rate]) => [id, rate / mean]));
}

const rateOf = (rates: Rates, { id }: Weighted) => rates.get(id) ?? 1;
const partOf = (rates: Rates, channel: Weighted) => (channel.weight + BASE) * rateOf(rates, channel);

/** 同一档里能用的几条通道各分到百分之几。 */
export function sharesOf(channels: readonly Weighted[], rates: Rates): Map<string, number> {
  const total = add(channels.map((channel) => partOf(rates, channel)));
  return new Map(channels.map((channel) => [channel.id, (partOf(rates, channel) / total) * 100]));
}

/**
 * 反过来：要让 `target` 里的通道分到指定的比例，权重各该写多少。
 * 其余的互相之间比例不变，权重也尽量不动；只有整数凑不出来，或者有一条要小于 0 时，才把一整档一起放大。
 * `idle` 是这一档里暂时用不上的，整档缩放时也要计入，恢复以后还是原来的分量。
 */
export function weightsFor(
  channels: readonly Weighted[],
  rates: Rates,
  target: ReadonlyMap<string, number>,
  idle: readonly Weighted[] = [],
): Map<string, number> {
  const rest = channels.filter(({ id }) => !target.has(id));
  const free = 100 - add([...target.values()]);
  const part = (list: readonly Weighted[]) => add(list.map((channel) => partOf(rates, channel)));
  /** 百分之一相当于多少。 */
  const unit = rest.length > 0 && free > 0 ? part(rest) / free : part(channels) / 100;
  const raw = [
    ...channels.map((channel) => {
      const share = target.get(channel.id);
      return share === undefined ? channel.weight + BASE : (share * unit) / rateOf(rates, channel);
    }),
    ...idle.map(({ weight }) => weight + BASE),
  ];
  // 按加过基础值的分量计算边界。平时不缩小，避免改写没动过的通道。
  const minimum = BASE / Math.min(...raw);
  const maximum = (MAX_WEIGHT + BASE) / Math.max(...raw);
  const least = Math.max(1, minimum);
  // 权重差 1，比例最多差一个百分点。
  const precise = Math.max(
    minimum,
    ...channels.flatMap((channel) => (target.has(channel.id) ? [rateOf(rates, channel) / unit] : [])),
  );
  const fine = Math.max(1, precise);
  const write = (wanted: number) => {
    // 超限时尽量缩到最小权重为 0，给下次调整留出空间。比例过于悬殊时以上限为准。
    const scale = wanted > maximum ? Math.min(precise, maximum) : wanted;
    return new Map([...channels, ...idle].map(({ id }, index) => {
      const weight = Math.round(raw[index]! * scale - BASE);
      return [id, Math.min(MAX_WEIGHT, Math.max(0, weight))];
    }));
  };
  // 几条都在变时始终用同一个倍数，拖动时权重不会忽大忽小。
  if (rest.length === 0) return write(fine);
  const kept = write(least);
  if (target.size > 1) return kept;
  const got = sharesOf(channels.map(({ id }) => ({ id, weight: kept.get(id)! })), rates);
  return [...target].every(([id, share]) => Math.abs(got.get(id)! - share) < 0.5) ? kept : write(fine);
}
